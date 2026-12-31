namespace MacSign.Signing.Verification;

/// <summary>The result of verifying a file's Authenticode signature.</summary>
public sealed record VerifyReport
{
    /// <summary>True if the file carries a signature.</summary>
    public bool IsSigned { get; init; }

    /// <summary>
    /// True if the signature is intact: the file is unmodified since signing AND the
    /// signer's signature verifies. Independent of chain trust — this is the verdict
    /// MacSign can assert authoritatively on macOS.
    /// </summary>
    public bool SignatureValid { get; init; }

    /// <summary>
    /// True if the file provably changed after it was signed. False when the signature covers
    /// the file, and also when that can't be judged (for example an old SHA-1 signature).
    /// </summary>
    public bool Altered { get; init; }

    /// <summary>True if the signature matches the rest of the file but isn't where Windows
    /// expects it, so bytes could be hidden beside it.</summary>
    public bool Misplaced { get; init; }

    /// <summary>
    /// True if the signature was checked and doesn't hold, for whatever reason. Unlike
    /// <c>!SignatureValid</c>, false for a signature we can't check (for example SHA-1).
    /// </summary>
    public bool Broken { get; init; }

    public string? SignerSubject { get; init; }
    public string? SignerIssuer { get; init; }
    public string? SignerSerialNumber { get; init; }

    /// <summary>The RFC3161 timestamp time, if the signature is timestamped.</summary>
    public DateTimeOffset? Timestamp { get; init; }

    /// <summary>
    /// Every signer on the file (a co-signed binary has more than one). The first entry
    /// mirrors the <c>Signer*</c>/<c>Timestamp</c> fields above.
    /// </summary>
    public IReadOnlyList<SignerInfoSummary> Signers { get; init; } = [];

    /// <summary>True if the primary signature carries a nested signature (e.g. SHA-1 + SHA-256 dual sign).</summary>
    public bool HasNestedSignature { get; init; }

    /// <summary>True only if the certificate chain builds to a trusted root on this OS.</summary>
    public bool ChainTrusted { get; init; }

    /// <summary>Human note about chain status (e.g. the macOS "Microsoft roots absent" caveat).</summary>
    public string? ChainNote { get; init; }

    /// <summary>Set when the file couldn't be parsed/verified at all.</summary>
    public string? Error { get; init; }

    public static VerifyReport Unsigned() => new() { IsSigned = false };
    public static VerifyReport Failed(string error) => new() { IsSigned = false, Error = error };
}

/// <summary>One signer on a verified file.</summary>
public sealed record SignerInfoSummary
{
    public string? Subject { get; init; }
    public string? Issuer { get; init; }

    /// <summary>True if this signer's signature verifies and the file digest matches.</summary>
    public bool SignatureValid { get; init; }

    /// <summary>This signer's RFC3161 timestamp, if validated.</summary>
    public DateTimeOffset? Timestamp { get; init; }
}
