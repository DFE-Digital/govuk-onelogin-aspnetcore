using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace GovUk.OneLogin.AspNetCore.Tests;

public class ProcessCoreIdentityJwtClaimActionTests
{
    private const string Sub = "urn:fdc:gov.uk:2022:abc";

    private readonly FakeCoreIdentityIssuer _issuer = new();

    [Fact]
    public async Task Run_CoreIdentityClaimNotPresent_AddsNoClaims()
    {
        var options = await CreateOptionsWithLoadedDidDocument();
        var identity = CreateIdentity(Sub);

        new ProcessCoreIdentityJwtClaimAction(options).Run(UserInfo(new { sub = Sub }), identity, "issuer");

        Assert.Single(identity.Claims);
    }

    [Fact]
    public async Task Run_ValidCoreIdentity_AddsCoreIdentityAndVcClaims()
    {
        var options = await CreateOptionsWithLoadedDidDocument();
        var identity = CreateIdentity(Sub);
        var jwt = _issuer.CreateCoreIdentityJwt(Sub);

        new ProcessCoreIdentityJwtClaimAction(options).Run(
            UserInfo(new Dictionary<string, object> { ["sub"] = Sub, [OneLoginClaimTypes.CoreIdentity] = jwt }),
            identity,
            "issuer");

        Assert.Equal(jwt, identity.FindFirst(OneLoginClaimTypes.CoreIdentity)?.Value);

        var principal = new ClaimsPrincipal(identity);
        Assert.Equal("Kenneth Decerqueira", principal.GetCoreIdentityName().FullName);
        Assert.Equal(new DateOnly(1965, 7, 8), principal.GetCoreIdentityBirthDate().Value);
    }

    [Fact]
    public async Task Run_CoreIdentitySubDoesNotMatchIdTokenSub_Throws()
    {
        var options = await CreateOptionsWithLoadedDidDocument();
        var identity = CreateIdentity(Sub);
        var jwt = _issuer.CreateCoreIdentityJwt("urn:fdc:gov.uk:2022:someone-else");

        var action = new ProcessCoreIdentityJwtClaimAction(options);

        Assert.Throws<SecurityTokenException>(() => action.Run(
            UserInfo(new Dictionary<string, object> { ["sub"] = Sub, [OneLoginClaimTypes.CoreIdentity] = jwt }),
            identity,
            "issuer"));
        Assert.Null(identity.FindFirst(OneLoginClaimTypes.CoreIdentity));
    }

    [Fact]
    public async Task Run_CoreIdentityFailsValidation_Throws()
    {
        var options = await CreateOptionsWithLoadedDidDocument();
        var identity = CreateIdentity(Sub);
        var jwt = new FakeCoreIdentityIssuer().CreateCoreIdentityJwt(Sub);

        var action = new ProcessCoreIdentityJwtClaimAction(options);

        Assert.ThrowsAny<SecurityTokenException>(() => action.Run(
            UserInfo(new Dictionary<string, object> { ["sub"] = Sub, [OneLoginClaimTypes.CoreIdentity] = jwt }),
            identity,
            "issuer"));
    }

    [Fact]
    public async Task OnTokenResponseReceived_UsesBackchannelHttpClientAcrossRequests()
    {
        // Regression test: the DID document must be fetched with a long-lived HttpClient,
        // not one scoped to (and disposed with) the request that first loaded it.
        var handler = new StubHttpMessageHandler()
            .RespondWithJson(_issuer.CreateDidDocument(), maxAge: TimeSpan.Zero)
            .RespondWithJson(_issuer.CreateDidDocument(), maxAge: TimeSpan.FromHours(1));
        var options = CreateOptions(handler);

        using (var services = new ServiceCollection().AddLogging().BuildServiceProvider())
        {
            await options.OnTokenResponseReceived(CreateTokenResponseReceivedContext(options, services));
        }

        await Task.Delay(10, TestContext.Current.CancellationToken);

        using (var services = new ServiceCollection().AddLogging().BuildServiceProvider())
        {
            await options.OnTokenResponseReceived(CreateTokenResponseReceivedContext(options, services));
        }

        Assert.Equal(2, handler.Requests.Count);
    }

    private OneLoginOptions CreateOptions(StubHttpMessageHandler handler)
    {
        var options = new OneLoginOptions { Environment = FakeCoreIdentityIssuer.Environment };
        options.Claims.Add(OneLoginClaimTypes.CoreIdentity);
        options.OpenIdConnectOptions.Backchannel = new HttpClient(handler);
        return options;
    }

    private async Task<OneLoginOptions> CreateOptionsWithLoadedDidDocument()
    {
        var options = CreateOptions(new StubHttpMessageHandler().RespondWithJson(_issuer.CreateDidDocument()));

        using var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        await options.OnTokenResponseReceived(CreateTokenResponseReceivedContext(options, services));

        return options;
    }

    private static TokenResponseReceivedContext CreateTokenResponseReceivedContext(OneLoginOptions options, IServiceProvider services) =>
        new(
            new DefaultHttpContext { RequestServices = services },
            new AuthenticationScheme(OneLoginDefaults.AuthenticationScheme, null, typeof(OneLoginHandler)),
            options.OpenIdConnectOptions,
            new ClaimsPrincipal(),
            new AuthenticationProperties())
        {
            TokenEndpointResponse = new OpenIdConnectMessage()
        };

    private static ClaimsIdentity CreateIdentity(string sub) => new(new[] { new Claim("sub", sub) }, "test");

    private static JsonElement UserInfo(object value) => JsonSerializer.SerializeToElement(value);
}
