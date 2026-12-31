namespace MacSign.Signing;

/// <summary>What a signing run did with one file.</summary>
public enum SignedFileOutcome
{
    /// <summary>Signed by this run.</summary>
    Signed,

    /// <summary>Left alone: it already carried a signature.</summary>
    AlreadySigned,

    /// <summary>Left alone: it already carried a signature, but one that doesn't match the
    /// file's contents — it was changed after it was signed, and Windows will reject it.
    /// Only SHA-256 signatures can be judged; older ones report as AlreadySigned.</summary>
    AlreadySignedButAltered,

    /// <summary>Left alone: it already carried a signature, but whether that signature still
    /// matches can't be checked, for example on a script that isn't saved as Unicode.</summary>
    AlreadySignedButUnverifiable,

    /// <summary>Signing it failed; the file is unchanged.</summary>
    Failed,
}

/// <summary>One file in a signing run.</summary>
/// <param name="Path">The file's path.</param>
/// <param name="Outcome">What happened to it.</param>
/// <param name="Signer">Certificate subject of the signature it carries now, when known.</param>
/// <param name="Timestamped">True when this run signed it and attached an RFC3161 timestamp.</param>
public sealed record SignedFile(string Path, SignedFileOutcome Outcome, string? Signer = null, bool Timestamped = false);

/// <summary>Outcome of a signing run.</summary>
/// <param name="Success">True if every targeted file is now signed (or was already signed). A
/// folder run can succeed and still contain <see cref="SignedFileOutcome.AlreadySignedButAltered"/>
/// or <see cref="SignedFileOutcome.AlreadySignedButUnverifiable"/> files; a single file in one of
/// those states fails.</param>
/// <param name="Error">A human-readable message when not successful.</param>
public sealed record SignResult(bool Success, string? Error)
{
    /// <summary>
    /// For a cloud-backed credential, the account that authenticated to obtain it — e.g.
    /// <c>user@contoso.com (tenant 1234…)</c>. Null for a local key, whose identity is the
    /// certificate itself, and null when it couldn't be determined.
    /// <para>
    /// Display only. It is read from an unvalidated token (see the Azure backend's
    /// <c>JwtIdentity</c>) and must never gate a decision — it exists so a successful run can
    /// say <i>who</i> signed, which previously only a failure ever reported.
    /// </para>
    /// </summary>
    public string? AuthenticatedAs { get; init; }

    /// <summary>
    /// What happened to each file the run got to, in order. <see cref="Success"/> alone can't
    /// tell "signed by you" from "skipped, it already had a signature"; a caller that shows
    /// the user a result should say which.
    /// </summary>
    public IReadOnlyList<SignedFile> Files { get; init; } = [];

    public static SignResult Ok() => new(true, null);
    public static SignResult Fail(string error) => new(false, error);
}
