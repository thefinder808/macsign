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
    /// True when an already-signed file provably no longer matches its signature. False when
    /// it matches, and also when that can't be judged (only SHA-256 digests are recomputed).
    /// </summary>
    public static bool IsAltered(ISignatureFormat format, byte[] fileBytes)
    {
        try
        {
            if (!format.TryExtractSignature(fileBytes, out var pkcs7)) return false;
            var cms = new SignedCms();
            cms.Decode(pkcs7);
            return SpcDigest.TryReadSha256(cms.ContentInfo.Content, out var embedded)
                && !embedded.AsSpan().SequenceEqual(format.ComputeDigest(fileBytes));
        }
        catch
        {
            return false;
        }
    }
}
