using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using MacSign.Signing.Credentials;
using Net.Pkcs11Interop.X509Store;

namespace MacSign.Signing.Pkcs11;

/// <summary>
/// A credential whose private key lives on a PKCS#11 token / HSM. The key never
/// enters this process: <see cref="SigningKey"/> is a delegating RSA/ECDsa that
/// performs the actual signature operation on the token (via Pkcs11Interop).
/// </summary>
internal sealed class Pkcs11CredentialSigner : ICredentialSigner
{
    private readonly Pkcs11X509Store _store;
    private readonly X509Certificate2 _certificate;
    private readonly AsymmetricAlgorithm _signingKey;
    private readonly List<X509Certificate2> _chain = [];

    public Pkcs11CredentialSigner(string modulePath, string? pin, string? thumbprint)
    {
        _store = new Pkcs11X509Store(modulePath, new StaticPinProvider(pin));

        // Opening the store logs into the token (PIN). If anything below throws — no matching
        // cert, an inaccessible key, an enumeration/parse error — dispose the store so that
        // authenticated session is closed rather than leaked.
        try
        {
            // The store lists every certificate on the token and pairs each with its private
            // key by CKA_ID. Only those with a key can sign; the rest are usually the CA
            // certificates a vendor loads alongside, which belong in the signature's chain.
            var all = new List<Pkcs11X509Certificate>();
            foreach (var slot in _store.Slots)
            {
                if (slot.Token is not { } token)
                    continue;
                all.AddRange(token.Certificates);
            }
            var candidates = all.Where(c => c.HasPrivateKeyObject).ToList();

            var chosen = thumbprint is not null
                ? candidates.FirstOrDefault(c =>
                    string.Equals(c.Info.ParsedCertificate.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase))
                : candidates.Count == 1 ? candidates[0] : null;

            if (chosen is null)
                throw new InvalidOperationException(candidates.Count switch
                {
                    0 => "No certificate with a private key was found on the token.",
                    _ => $"{candidates.Count} signing certificates found on the token — pass a thumbprint to select one.",
                });

            _certificate = chosen.Info.ParsedCertificate;
            _signingKey = chosen.GetPrivateKey()
                ?? throw new InvalidOperationException("The token's private key is not accessible.");

            _chain.AddRange(IntermediatesFor(_certificate, all.Select(c => c.Info.ParsedCertificate).ToList()));
        }
        catch
        {
            _store.Dispose();
            throw;
        }
    }

    public X509Certificate2 Certificate => _certificate;

    public AsymmetricAlgorithm SigningKey => _signingKey;

    public IReadOnlyList<X509Certificate2> Chain => _chain;

    /// <summary>The issuers of <paramref name="leaf"/> found among <paramref name="available"/>,
    /// nearest first and without the self-signed root. Windows needs these embedded: it can't
    /// always download a missing intermediate, and then reports the publisher as untrusted.</summary>
    internal static IEnumerable<X509Certificate2> IntermediatesFor(
        X509Certificate2 leaf, IReadOnlyList<X509Certificate2> available)
    {
        var used = new HashSet<string> { leaf.Thumbprint };
        var pending = new Queue<X509Certificate2>([leaf]);
        while (pending.TryDequeue(out var current))
        {
            var issuers = available.Where(c =>
                c.SubjectName.RawData.AsSpan().SequenceEqual(current.IssuerName.RawData)
                && !c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData)).ToList();

            // A renewed CA keeps its name but gets a new key. The key identifiers say which one
            // issued this certificate; without them, embed every match and let Windows choose.
            var exact = issuers.Where(c => KeyIdsMatch(current, c)).ToList();
            foreach (var issuer in exact.Count > 0 ? exact : issuers)
                if (used.Add(issuer.Thumbprint))
                {
                    yield return issuer;
                    pending.Enqueue(issuer);
                }
        }
    }

    private static bool KeyIdsMatch(X509Certificate2 issued, X509Certificate2 issuer) =>
        issued.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().FirstOrDefault()?.KeyIdentifier is { } wanted
        && issuer.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault() is { } own
        && wanted.Span.SequenceEqual(own.SubjectKeyIdentifierBytes.Span);

    public void Dispose()
    {
        _signingKey.Dispose();
        foreach (var cert in _chain) cert.Dispose();
        _certificate.Dispose(); // parity with PfxCredentialSigner / AzureTrustedSigner
        _store.Dispose();
    }
}

/// <summary>Supplies a fixed PIN (or cancels, for a PIN-pad token) to the store.</summary>
internal sealed class StaticPinProvider(string? pin) : IPinProvider
{
    private readonly byte[]? _pin = pin is null ? null : Encoding.UTF8.GetBytes(pin);

    public GetPinResult GetTokenPin(Pkcs11X509StoreInfo storeInfo, Pkcs11SlotInfo slotInfo, Pkcs11TokenInfo tokenInfo)
        => new(cancel: _pin is null, pin: _pin!);

    public GetPinResult GetKeyPin(Pkcs11X509StoreInfo storeInfo, Pkcs11SlotInfo slotInfo, Pkcs11TokenInfo tokenInfo, Pkcs11X509CertificateInfo certificateInfo)
        => new(cancel: _pin is null, pin: _pin!);
}
