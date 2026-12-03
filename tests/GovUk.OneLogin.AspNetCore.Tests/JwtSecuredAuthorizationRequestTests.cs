using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace GovUk.OneLogin.AspNetCore.Tests;

public class JwtSecuredAuthorizationRequestTests
{
    private const string AuthorizationEndpoint = "https://oidc.integration.account.gov.uk/authorize";
    private const string ClientId = "test-client";

    [Fact]
    public void CreateAuthenticationRequestUrl_OnlyResponseTypeScopeClientIdAndRequestInUrl()
    {
        var message = new JwtSecuredAuthorizationRequestMessage(CreateMessage(), createJwt: _ => "the-jwt");

        var url = new Uri(message.CreateAuthenticationRequestUrl());

        Assert.Equal(AuthorizationEndpoint, url.GetLeftPart(UriPartial.Path));
        var query = QueryHelpers.ParseQuery(url.Query);
        Assert.Equal(new[] { "client_id", "request", "response_type", "scope" }, query.Keys.Order());
        Assert.Equal("code", query["response_type"]);
        Assert.Equal("openid email", query["scope"]);
        Assert.Equal(ClientId, query["client_id"]);
        Assert.Equal("the-jwt", query["request"]);
    }

    [Fact]
    public void CreateAuthenticationRequestUrl_PassesAllParametersAndIssuerToJwt()
    {
        IDictionary<string, object>? captured = null;
        var message = new JwtSecuredAuthorizationRequestMessage(CreateMessage(), createJwt: claims =>
        {
            captured = claims;
            return "the-jwt";
        });

        message.CreateAuthenticationRequestUrl();

        Assert.NotNull(captured);
        Assert.Equal(ClientId, captured["iss"]);
        Assert.Equal(ClientId, captured["client_id"]);
        Assert.Equal("code", captured["response_type"]);
        Assert.Equal("openid email", captured["scope"]);
        Assert.Equal("https://app.example/signin-oidc", captured["redirect_uri"]);
        Assert.Equal("the-state", captured["state"]);
        Assert.Equal("the-nonce", captured["nonce"]);
    }

    [Fact]
    public void CreateAuthenticationRequestUrl_VtrAndClaimsAreEmbeddedAsJsonNotStrings()
    {
        IDictionary<string, object>? captured = null;
        var message = new JwtSecuredAuthorizationRequestMessage(CreateMessage(), createJwt: claims =>
        {
            captured = claims;
            return "the-jwt";
        });

        message.CreateAuthenticationRequestUrl();

        var vtr = Assert.IsType<JsonElement>(captured!["vtr"]);
        Assert.Equal(JsonValueKind.Array, vtr.ValueKind);
        Assert.Equal("Cl.Cm", vtr[0].GetString());

        var claimsRequest = Assert.IsType<JsonElement>(captured["claims"]);
        Assert.Equal(JsonValueKind.Object, claimsRequest.ValueKind);
        Assert.True(claimsRequest.GetProperty("userinfo").TryGetProperty(OneLoginClaimTypes.CoreIdentity, out _));
    }

    [Fact]
    public void CreateAuthenticationRequestUrl_DoesNotMutateMessage()
    {
        var message = new JwtSecuredAuthorizationRequestMessage(CreateMessage(), createJwt: _ => "the-jwt");

        message.CreateAuthenticationRequestUrl();

        Assert.Equal("the-state", message.State);
        Assert.Null(message.GetParameter("request"));
    }

    [Fact]
    public async Task OnRedirectToIdentityProvider_SignsRequestObjectWithClientCredentials()
    {
        var signingKey = new RsaSecurityKey(RSA.Create(2048)) { KeyId = "client-key" };
        var options = new OneLoginOptions
        {
            Environment = OneLoginEnvironments.Integration,
            ClientId = ClientId,
            ClientAuthenticationCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.RsaSha256),
            UiLocales = "cy"
        };
        options.Claims.Add(OneLoginClaimTypes.CoreIdentity);
        options.OpenIdConnectOptions.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(
            new OpenIdConnectConfiguration { AuthorizationEndpoint = AuthorizationEndpoint });

        var context = new RedirectContext(
            new DefaultHttpContext(),
            new AuthenticationScheme(OneLoginDefaults.AuthenticationScheme, null, typeof(OneLoginHandler)),
            options.OpenIdConnectOptions,
            new AuthenticationProperties())
        {
            ProtocolMessage = new OpenIdConnectMessage
            {
                IssuerAddress = AuthorizationEndpoint,
                ClientId = ClientId,
                ResponseType = OpenIdConnectResponseType.Code,
                Scope = "openid email",
                RedirectUri = "https://app.example/signin-oidc",
                State = "the-state",
                Nonce = "the-nonce"
            }
        };

        await options.OnRedirectToIdentityProvider(context);

        var url = new Uri(context.ProtocolMessage.CreateAuthenticationRequestUrl());
        var request = QueryHelpers.ParseQuery(url.Query)["request"].ToString();

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(request, new TokenValidationParameters
        {
            ValidIssuer = ClientId,
            ValidAudience = AuthorizationEndpoint,
            IssuerSigningKey = signingKey,
            ValidateLifetime = false
        });
        Assert.True(result.IsValid, result.Exception?.ToString());

        var jwt = (JsonWebToken)result.SecurityToken;
        Assert.Equal("the-state", jwt.GetClaim("state").Value);
        Assert.Equal("the-nonce", jwt.GetClaim("nonce").Value);
        Assert.Equal("cy", jwt.GetClaim("ui_locales").Value);
        Assert.False(jwt.TryGetPayloadValue<long>("iat", out _));
        Assert.False(jwt.TryGetPayloadValue<long>("exp", out _));

        Assert.True(jwt.TryGetPayloadValue<string[]>("vtr", out var vtr));
        Assert.Equal(new[] { "Cl.Cm" }, vtr);

        Assert.True(jwt.TryGetPayloadValue<JsonElement>("claims", out var claims));
        Assert.True(claims.GetProperty("userinfo").TryGetProperty(OneLoginClaimTypes.CoreIdentity, out _));
    }

    private static OpenIdConnectMessage CreateMessage()
    {
        var message = new OpenIdConnectMessage
        {
            IssuerAddress = AuthorizationEndpoint,
            ClientId = ClientId,
            ResponseType = OpenIdConnectResponseType.Code,
            Scope = "openid email",
            RedirectUri = "https://app.example/signin-oidc",
            State = "the-state",
            Nonce = "the-nonce"
        };
        message.SetParameter("vtr", """["Cl.Cm"]""");
        message.SetParameter("claims", $$$"""{"userinfo":{"{{{OneLoginClaimTypes.CoreIdentity}}}":null}}""");
        return message;
    }
}
