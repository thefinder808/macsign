using MacSign.Signing.Cms;
using MacSign.Signing.Credentials;
using MacSign.Signing.Formats;

namespace MacSign.Signing.Engine;

/// <summary>
/// The format-agnostic signing pipeline for a single file's bytes:
/// digest → build SPC → assemble CMS → embed. Pure (no I/O), so it's easily tested.
/// </summary>
internal static class SignEngine
{
    public static async Task<byte[]> SignFileBytesAsync(
        ISignatureFormat format, ICredentialSigner credential, SigningOptions options,
        byte[] fileBytes, CancellationToken ct)
    {
        byte[] digest = format.ComputeDigest(fileBytes);
        byte[] spc = format.BuildSpcIndirectData(digest);
        byte[] pkcs7 = await new AuthenticodeCmsBuilder().BuildAsync(spc, credential, options, ct);
        byte[] signed = format.Embed(fileBytes, pkcs7);

        // Read the result back before anyone writes it to disk: the signature must be found
        // again and must still cover the file. A file that breaks an assumption of the format
        // code then fails loudly here instead of being reported as signed.
        if (!format.TryExtractSignature(signed, out var readBack)
            || !readBack.AsSpan().SequenceEqual(pkcs7)
            || !format.ComputeDigest(signed).AsSpan().SequenceEqual(digest))
            throw new InvalidDataException(
                "the signature could not be read back from the signed file, so the file was left unchanged.");

        return signed;
    }
}
