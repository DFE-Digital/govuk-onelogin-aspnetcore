using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;

namespace GovUk.OneLogin.AspNetCore.Tests;

public class CoreIdentityHelperTests
{
    private readonly FakeCoreIdentityIssuer _issuer = new();
    private readonly StubHttpMessageHandler _handler = new();

    private CoreIdentityHelper CreateHelper() =>
        new(
            new HttpClient(_handler),
            new OneLoginOptions { Environment = FakeCoreIdentityIssuer.Environment },
            NullLogger<CoreIdentityHelper>.Instance);

    [Fact]
    public void ValidateCoreIdentity_BeforeDidDocumentLoaded_Throws()
    {
        var helper = CreateHelper();

        Assert.Throws<InvalidOperationException>(() => helper.ValidateCoreIdentity(_issuer.CreateCoreIdentityJwt("sub")));
    }

    [Fact]
    public async Task EnsureDidDocument_FetchesFromEnvironmentDidEndpoint()
    {
        _handler.RespondWithJson(_issuer.CreateDidDocument());
        var helper = CreateHelper();

        await helper.EnsureDidDocument();

        var request = Assert.Single(_handler.Requests);
        Assert.Equal(FakeCoreIdentityIssuer.DidEndpoint, request.RequestUri!.ToString());
    }

    [Fact]
    public async Task EnsureDidDocument_InitialLoadFails_Throws()
    {
        _handler.RespondWithStatus(HttpStatusCode.InternalServerError);
        var helper = CreateHelper();

        await Assert.ThrowsAsync<HttpRequestException>(helper.EnsureDidDocument);
    }

    [Theory]
    [InlineData("""{ "assertionMethod": [] }""")]
    [InlineData("""{ "id": 42, "assertionMethod": [] }""")]
    [InlineData("""{ "id": "did:web:example" }""")]
    [InlineData("""{ "id": "did:web:example", "assertionMethod": {} }""")]
    public async Task EnsureDidDocument_MalformedDocument_Throws(string document)
    {
        _handler.RespondWithJson(document);
        var helper = CreateHelper();

        await Assert.ThrowsAsync<Exception>(helper.EnsureDidDocument);
    }

    [Fact]
    public async Task EnsureDidDocument_WithinMaxAge_DoesNotRefetch()
    {
        _handler.RespondWithJson(_issuer.CreateDidDocument(), maxAge: TimeSpan.FromHours(1));
        var helper = CreateHelper();

        await helper.EnsureDidDocument();
        await helper.EnsureDidDocument();

        Assert.Single(_handler.Requests);
    }

    [Fact]
    public async Task EnsureDidDocument_NoCacheControl_DoesNotRefetch()
    {
        _handler.RespondWithJson(_issuer.CreateDidDocument());
        var helper = CreateHelper();

        await helper.EnsureDidDocument();
        await helper.EnsureDidDocument();

        Assert.Single(_handler.Requests);
    }

    [Fact]
    public async Task EnsureDidDocument_Expired_RefetchesAndUsesNewDocument()
    {
        var rotatedIssuer = new FakeCoreIdentityIssuer("key-2");
        _handler
            .RespondWithJson(_issuer.CreateDidDocument(), maxAge: TimeSpan.Zero)
            .RespondWithJson(rotatedIssuer.CreateDidDocument(), maxAge: TimeSpan.FromHours(1));
        var helper = CreateHelper();

        await helper.EnsureDidDocument();
        await Task.Delay(10, TestContext.Current.CancellationToken);
        await helper.EnsureDidDocument();

        Assert.Equal(2, _handler.Requests.Count);
        helper.ValidateCoreIdentity(rotatedIssuer.CreateCoreIdentityJwt("sub"));
        Assert.ThrowsAny<SecurityTokenException>(() => helper.ValidateCoreIdentity(_issuer.CreateCoreIdentityJwt("sub")));
    }

    [Fact]
    public async Task EnsureDidDocument_Expired_RefreshFails_KeepsCachedDocument()
    {
        _handler
            .RespondWithJson(_issuer.CreateDidDocument(), maxAge: TimeSpan.Zero)
            .RespondWithStatus(HttpStatusCode.ServiceUnavailable);
        var helper = CreateHelper();

        await helper.EnsureDidDocument();
        await Task.Delay(10, TestContext.Current.CancellationToken);
        await helper.EnsureDidDocument();

        Assert.Equal(2, _handler.Requests.Count);
        helper.ValidateCoreIdentity(_issuer.CreateCoreIdentityJwt("sub"));
    }

    [Fact]
    public async Task ValidateCoreIdentity_ValidJwt_ReturnsPrincipalWithClaims()
    {
        var helper = await CreateLoadedHelper();

        var principal = helper.ValidateCoreIdentity(_issuer.CreateCoreIdentityJwt("urn:fdc:gov.uk:2022:abc"));

        Assert.Equal("urn:fdc:gov.uk:2022:abc", principal.Identity!.Name);
        Assert.NotNull(principal.FindFirst("vc"));
    }

    [Fact]
    public async Task ValidateCoreIdentity_WrongIssuer_Throws()
    {
        var helper = await CreateLoadedHelper();

        var jwt = _issuer.CreateCoreIdentityJwt("sub", issuer: "https://identity.account.gov.uk/");

        Assert.Throws<SecurityTokenInvalidIssuerException>(() => helper.ValidateCoreIdentity(jwt));
    }

    [Fact]
    public async Task ValidateCoreIdentity_KidControllerDoesNotMatchDidId_Throws()
    {
        // The DID document lists an assertion method whose id belongs to a different DID;
        // a JWT referencing it must be rejected even though the key itself is published.
        const string foreignKeyId = "did:web:attacker.example#key-1";
        _handler.RespondWithJson(_issuer.CreateDidDocument(keyId: foreignKeyId));
        var helper = CreateHelper();
        await helper.EnsureDidDocument();

        var jwt = _issuer.CreateCoreIdentityJwt("sub", keyId: foreignKeyId);

        Assert.ThrowsAny<SecurityTokenException>(() => helper.ValidateCoreIdentity(jwt));
    }

    [Fact]
    public async Task ValidateCoreIdentity_UnknownKid_Throws()
    {
        var helper = await CreateLoadedHelper();

        var jwt = _issuer.CreateCoreIdentityJwt("sub", keyId: $"{FakeCoreIdentityIssuer.DidId}#unknown");

        Assert.ThrowsAny<SecurityTokenException>(() => helper.ValidateCoreIdentity(jwt));
    }

    [Fact]
    public async Task ValidateCoreIdentity_SignedByKeyNotInDidDocument_Throws()
    {
        var helper = await CreateLoadedHelper();

        // Different key material using the same kid as the published key
        var impostor = new FakeCoreIdentityIssuer();
        var jwt = impostor.CreateCoreIdentityJwt("sub");

        Assert.ThrowsAny<SecurityTokenException>(() => helper.ValidateCoreIdentity(jwt));
    }

    private async Task<CoreIdentityHelper> CreateLoadedHelper()
    {
        _handler.RespondWithJson(_issuer.CreateDidDocument());
        var helper = CreateHelper();
        await helper.EnsureDidDocument();
        return helper;
    }
}
