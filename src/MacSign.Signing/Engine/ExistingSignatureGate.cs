using System.Security.Cryptography.Pkcs;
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
        try
        {
            var cms = new SignedCms();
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
            return (IsAltered(format, fileBytes, embedded)
                ? SignedFileOutcome.AlreadySignedButAltered : SignedFileOutcome.AlreadySigned, null);
        }
        catch (InvalidDataException ex)
        {
            return (SignedFileOutcome.AlreadySignedButUnverifiable, ex.Message);
        }
    }

    private static bool IsAltered(ISignatureFormat format, byte[] fileBytes, byte[] embedded) =>
        !embedded.AsSpan().SequenceEqual(format.ComputeDigest(fileBytes))
        && !IsMisplaced(format, fileBytes, embedded);

    /// <summary>The digest matches everything outside a signature in an unexpected place.</summary>
    public static bool IsMisplaced(ISignatureFormat format, byte[] fileBytes, byte[] embedded) =>
        format.DigestOutsideMisplacedSignature(fileBytes) is { } outside
        && embedded.AsSpan().SequenceEqual(outside);
}
