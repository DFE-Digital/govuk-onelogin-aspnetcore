using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace GovUk.OneLogin.AspNetCore.Tests;

/// <summary>
/// Stands in for One Login's identity service: owns a signing key, serves a DID document for it
/// and issues core identity JWTs signed with it.
/// </summary>
internal sealed class FakeCoreIdentityIssuer
{
    public const string Environment = OneLoginEnvironments.Integration;
    public const string DidId = "did:web:identity.integration.account.gov.uk";

    public static readonly string Issuer = OneLoginEnvironments.GetCoreIdentityClaimIssuer(Environment);
    public static readonly string DidEndpoint = OneLoginEnvironments.GetDidEndpoint(Environment);

    private readonly ECDsaSecurityKey _key;

    public FakeCoreIdentityIssuer(string keyFragment = "key-1")
    {
        KeyId = $"{DidId}#{keyFragment}";
        _key = new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)) { KeyId = KeyId };
    }

    public string KeyId { get; }

    public string CreateDidDocument(string? didId = null, string? keyId = null)
    {
        var jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(_key);

        return new JsonObject
        {
            ["@context"] = new JsonArray("https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1"),
            ["id"] = didId ?? DidId,
            ["assertionMethod"] = new JsonArray(
                new JsonObject
                {
                    ["type"] = "JsonWebKey",
                    ["id"] = keyId ?? KeyId,
                    ["controller"] = didId ?? DidId,
                    ["publicKeyJwk"] = new JsonObject
                    {
                        ["kty"] = jwk.Kty,
                        ["crv"] = jwk.Crv,
                        ["x"] = jwk.X,
                        ["y"] = jwk.Y,
                        ["alg"] = "ES256"
                    }
                })
        }.ToJsonString();
    }

    public string CreateCoreIdentityJwt(
        string sub,
        string? issuer = null,
        string? keyId = null,
        string vcJson = DefaultVcJson)
    {
        var handler = new JsonWebTokenHandler();

        var signingKey = keyId is null ? _key : new ECDsaSecurityKey(_key.ECDsa) { KeyId = keyId };

        return handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer ?? Issuer,
            Claims = new Dictionary<string, object>
            {
                ["sub"] = sub,
                ["vc"] = JsonSerializer.Deserialize<JsonElement>(vcJson)
            },
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.EcdsaSha256)
        });
    }

    public const string DefaultVcJson = """
        {
          "type": ["VerifiableCredential", "IdentityCheckCredential"],
          "credentialSubject": {
            "name": [
              {
                "nameParts": [
                  { "value": "Kenneth", "type": "GivenName" },
                  { "value": "Decerqueira", "type": "FamilyName" }
                ]
              }
            ],
            "birthDate": [ { "value": "1965-07-08" } ]
          }
        }
        """;
}

/// <summary>
/// An <see cref="HttpMessageHandler"/> that returns queued responses and records requests.
/// </summary>
internal sealed class StubHttpMessageHandler : HttpMessageHandler
{
    private readonly Queue<Func<HttpRequestMessage, HttpResponseMessage>> _responses = new();

    public List<HttpRequestMessage> Requests { get; } = new();

    public StubHttpMessageHandler RespondWithJson(string json, TimeSpan? maxAge = null)
    {
        _responses.Enqueue(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json")
            };

            if (maxAge is not null)
            {
                response.Headers.CacheControl = new CacheControlHeaderValue { MaxAge = maxAge };
            }

            return response;
        });

        return this;
    }

    public StubHttpMessageHandler RespondWithStatus(HttpStatusCode statusCode)
    {
        _responses.Enqueue(_ => new HttpResponseMessage(statusCode));
        return this;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Add(request);

        if (!_responses.TryDequeue(out var next))
        {
            throw new InvalidOperationException($"Unexpected request: {request.Method} {request.RequestUri}");
        }

        return Task.FromResult(next(request));
    }
}
