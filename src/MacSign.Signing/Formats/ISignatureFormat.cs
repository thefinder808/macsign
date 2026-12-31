namespace MacSign.Signing.Formats;

/// <summary>
/// A per-file-format signer. Knows how to digest a file the Authenticode way,
/// splice an opaque PKCS#7 blob into it, and detect/extract an existing
/// signature. It is credential- and CMS-agnostic.
/// </summary>
internal interface ISignatureFormat
{
    /// <summary>True if this format handles <paramref name="path"/> (by extension).</summary>
    bool CanHandle(string path);

    /// <summary>The Authenticode digest of the file (SHA-256), with format-specific exclusions.</summary>
    byte[] ComputeDigest(byte[] fileBytes);

    /// <summary>The <c>SpcIndirectDataContent</c> DER that the CMS will sign, wrapping <paramref name="fileDigest"/>.</summary>
    byte[] BuildSpcIndirectData(byte[] fileDigest);

    /// <summary>Return a new byte[] with the assembled PKCS#7 blob embedded.</summary>
    byte[] Embed(byte[] fileBytes, byte[] pkcs7Der);

    /// <summary>Extract an existing embedded PKCS#7, if present.</summary>
    bool TryExtractSignature(byte[] fileBytes, out byte[] pkcs7Der);

    /// <summary>
    /// Strip an existing signature. Returns true with the unsigned bytes if one was present,
    /// or false (and the original bytes) if the file wasn't signed.
    /// </summary>
    bool TryRemoveSignature(byte[] fileBytes, out byte[] unsignedBytes);

    /// <summary>For a signature that sits where a verifier may not expect it: the digest of
    /// everything outside it. A match doesn't make the file valid (bytes hidden next to the
    /// signature would go unseen), but it does mean we can't claim the file was changed.</summary>
    byte[]? DigestOutsideMisplacedSignature(byte[] fileBytes) => null;
}
