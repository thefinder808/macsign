using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using MacSign.Signing.Formats.Pe;
using MacSign.Signing.Pkcs11;

namespace MacSign.Signing.Tests;

public class Pkcs11Tests
{
    [Fact]
    public void Pkcs11_mode_with_a_missing_module_fails_clearly()
    {
        Pkcs11Backend.Register();
        var signer = AuthenticodeSigner.TryCreate(
            new SigningOptions { CertMode = CertMode.Pkcs11, Pkcs11ModulePath = "/no/such/module.so" },
            out var error);

        Assert.Null(signer);
        Assert.Contains("module not found", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Sign_a_PE_with_a_SoftHSM_token()
    {
        using var hsm = await SoftHsm.TryProvisionAsync();
        if (hsm is null)
            return; // softhsm2 / opensc not installed — skip

        Pkcs11Backend.Register();

        var dll = FixturePe.CopyToTemp(hsm.Dir);
        var options = new SigningOptions
        {
            CertMode = CertMode.Pkcs11,
            Pkcs11ModulePath = hsm.ModulePath,
            Secret = SoftHsm.Pin,
            Description = "MacSign HSM",
        };

        var signer = AuthenticodeSigner.TryCreate(options, out var error);
        Assert.NotNull(signer);
        Assert.Null(error);

        var result = await signer!.SignAsync(hsm.Dir, dll, options);
        Assert.True(result.Success, result.Error);

        // The signature (made with a key that never left the token) verifies.
        var pe = new PeFormat();
        Assert.True(pe.TryExtractSignature(await File.ReadAllBytesAsync(dll), out var pkcs7));
        var cms = new SignedCms();
        cms.Decode(pkcs7);
        cms.CheckSignature(verifySignatureOnly: true);
        Assert.Contains("MacSign Test", cms.SignerInfos[0].Certificate!.Subject);
    }

    [Fact]
    public async Task A_token_with_ca_certificates_signs_and_embeds_the_intermediate()
    {
        using var hsm = await SoftHsm.TryProvisionAsync(withCaCerts: true);
        if (hsm is null)
            return; // softhsm2 / opensc not installed — skip

        Pkcs11Backend.Register();
        var dll = FixturePe.CopyToTemp(hsm.Dir);
        var options = new SigningOptions
        {
            CertMode = CertMode.Pkcs11, Pkcs11ModulePath = hsm.ModulePath, Secret = SoftHsm.Pin,
        };

        // No thumbprint: the CA certificates have no key, so there is only one to choose.
        var result = await AuthenticodeSigner.TryCreate(options, out _)!.SignAsync(hsm.Dir, dll, options);
        Assert.True(result.Success, result.Error);

        Assert.True(new PeFormat().TryExtractSignature(await File.ReadAllBytesAsync(dll), out var pkcs7));
        var cms = new SignedCms();
        cms.Decode(pkcs7);
        var subjects = cms.Certificates.Select(c => c.Subject).ToList();
        Assert.Contains("CN=MacSign Test", subjects);
        Assert.Contains("CN=MacSign Test Intermediate", subjects);
        Assert.DoesNotContain("CN=MacSign Test Root", subjects);
    }

    [Fact]
    public void A_renewed_intermediate_is_told_apart_from_the_old_one_with_the_same_name()
    {
        using var rootKey = RSA.Create(2048);
        using var root = Ca("CN=Root", rootKey, null, null);
        using var oldKey = RSA.Create(2048);
        using var newKey = RSA.Create(2048);
        using var oldCa = Ca("CN=Intermediate", oldKey, root, rootKey);
        using var newCa = Ca("CN=Intermediate", newKey, root, rootKey);

        using var leafKey = RSA.Create(2048);
        using var leaf = Issue("CN=Leaf", leafKey, newCa, newKey, ca: false, withKeyId: true);
        Assert.Equal([newCa], Pkcs11CredentialSigner.IntermediatesFor(leaf, [oldCa, newCa, root]));

        // Without key identifiers there is no telling, so both are embedded.
        using var bare = Issue("CN=Leaf", leafKey, newCa, newKey, ca: false, withKeyId: false);
        Assert.Equal([oldCa, newCa], Pkcs11CredentialSigner.IntermediatesFor(bare, [oldCa, newCa, root]));
    }

    private static X509Certificate2 Ca(string name, RSA key, X509Certificate2? issuer, RSA? issuerKey) =>
        Issue(name, key, issuer, issuerKey, ca: true, withKeyId: true);

    private static X509Certificate2 Issue(string name, RSA key, X509Certificate2? issuer, RSA? issuerKey, bool ca, bool withKeyId)
    {
        var req = new CertificateRequest(name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        if (issuer is not null && withKeyId)
            req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        DateTimeOffset from = DateTimeOffset.UtcNow.AddDays(-1), to = from.AddDays(30);
        return issuer is null
            ? req.CreateSelfSigned(from, to)
            : req.Create(issuer.SubjectName, X509SignatureGenerator.CreateForRSA(issuerKey!, RSASignaturePadding.Pkcs1),
                from, to, RandomNumberGenerator.GetBytes(8));
    }
}
