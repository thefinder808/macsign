using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using MacSign.Signing.Cms;
using MacSign.Signing.Formats;
using MacSign.Signing.Verification;

namespace MacSign.Signing.Engine;

/// <summary>
/// Decides whether a file is already signed (so we skip it rather than clobber an
/// existing signature). Native — replaces the old <c>osslsigncode verify</c> shell-out.
/// </summary>
internal static class ExistingSignatureGate
{
    public static bool IsSigned(ISignatureFormat format, byte[] fileBytes, out string? subject)
    {
        if (format.TryExtractSignature(fileBytes, out var pkcs7))
        {
            subject = SignatureInspector.TrySubject(pkcs7);
            return true;
        }
        subject = null;
        return false;
    }

    /// <summary>
    /// How an already-signed file relates to its signature: <see cref="SignedFileOutcome.AlreadySigned"/>
    /// when it matches or uses an older digest we don't recompute,
    /// <see cref="SignedFileOutcome.AlreadySignedButAltered"/> when it provably doesn't, and
    /// <see cref="SignedFileOutcome.AlreadySignedButUnverifiable"/> with a reason when the content
    /// can't be hashed reliably.
    /// </summary>
    public static (SignedFileOutcome Outcome, string? Reason) Judge(ISignatureFormat format, byte[] fileBytes)
    {
        byte[] embedded;
        var cms = new SignedCms();
        try
        {
            if (!format.TryExtractSignature(fileBytes, out var pkcs7)) return (SignedFileOutcome.AlreadySigned, null);
            cms.Decode(pkcs7);
            if (!SpcDigest.TryReadSha256(cms.ContentInfo.Content, out embedded)) return (SignedFileOutcome.AlreadySigned, null);
        }
        catch (Exception ex)
        {
            return (SignedFileOutcome.AlreadySignedButUnverifiable, "the signature can't be read: " + ex.Message);
        }

        try
        {
            if (!embedded.AsSpan().SequenceEqual(format.ComputeDigest(fileBytes)))
                return IsMisplaced(format, fileBytes, embedded)
                    ? (SignedFileOutcome.AlreadySignedButUnverifiable, "the signature isn't where Windows expects it.")
                    : (SignedFileOutcome.AlreadySignedButAltered, null);
        }
        // Whatever a damaged file makes its reader throw: it is still a signed file we must
        // leave alone, not a failure to sign.
        catch (Exception ex)
        {
            return (SignedFileOutcome.AlreadySignedButUnverifiable, ex.Message);
        }

        return IsIntact(cms)
            ? (SignedFileOutcome.AlreadySigned, null)
            : (SignedFileOutcome.AlreadySignedButUnverifiable, "the signature itself is damaged.");
    }

    /// <summary>The primary signer's signature verifies over Authenticode content.</summary>
    private static bool IsIntact(SignedCms cms)
    {
        if (cms.ContentInfo.ContentType?.Value != AuthenticodeOids.SpcIndirectDataContent || cms.SignerInfos.Count == 0)
            return false;
        try { cms.SignerInfos[0].CheckSignature(verifySignatureOnly: true); return true; }
        catch (CryptographicException) { return false; }
    }

    /// <summary>The digest matches everything outside a signature in an unexpected place.</summary>
    public static bool IsMisplaced(ISignatureFormat format, byte[] fileBytes, byte[] embedded) =>
        format.DigestOutsideMisplacedSignature(fileBytes) is { } outside
        && embedded.AsSpan().SequenceEqual(outside);
}
