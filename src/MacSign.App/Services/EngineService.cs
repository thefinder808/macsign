using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MacSign.Signing;
using MacSign.Signing.Verification;

namespace MacSign.App.Services;

/// <summary>Outcome of a signature-removal attempt. Removed=false with a null Error
/// means the file simply wasn't signed; a non-null Error is an IO/format failure.</summary>
public sealed record RemoveOutcome(bool Removed, string? Error);

/// <summary>What is wrong with a file's existing signature, if anything.</summary>
public enum SignatureProblem
{
    None,
    /// <summary>The file was changed after it was signed; Windows will reject it.</summary>
    Altered,
    /// <summary>The signature is damaged, or can't be checked against the content.</summary>
    Unverifiable,
}

/// <summary>
/// Thin façade over the MacSign.Signing engine — the one place the GUI touches
/// the engine. Keeps view-models free of engine wiring.
/// </summary>
public class EngineService
{
    public bool IsSignable(string path) => SignableExtensions.IsSignable(path);

    /// <summary>Best-effort: is this file already Authenticode-signed, and if so, is there a
    /// problem with that signature worth showing?</summary>
    public (bool Signed, SignatureProblem Problem) ExistingSignature(string path)
    {
        try
        {
            var r = Verify(path);
            return (r.IsSigned, !r.IsSigned ? SignatureProblem.None
                : r.Altered ? SignatureProblem.Altered
                : r.Broken || r.Error is not null ? SignatureProblem.Unverifiable
                : SignatureProblem.None);
        }
        catch { return (false, SignatureProblem.None); }
    }

    public virtual AuthenticodeSigner? TryCreateSigner(SigningOptions options, out string? error)
        => AuthenticodeSigner.TryCreate(options, out error);

    /// <summary>
    /// Sign exactly one file. With <c>SignAllSignableFiles=false</c> the engine
    /// signs only <paramref name="filePath"/> (CollectTargets → [setupFile]).
    /// </summary>
    public virtual Task<SignResult> SignOneAsync(AuthenticodeSigner signer, string filePath,
        SigningOptions options, IProgress<string>? log, CancellationToken ct)
    {
        var full = Path.GetFullPath(filePath);
        var dir = Path.GetDirectoryName(full) ?? ".";
        return signer.SignAsync(dir, full, options, log, ct);
    }

    /// <summary>
    /// Who a sign would go out as, for the Azure credential described by <paramref name="options"/>.
    /// Costs a token, not a signature — it deliberately does not build a credential signer,
    /// whose certificate-discovery probe is a real Trusted Signing operation.
    /// </summary>
    public virtual Task<string?> DescribeAzureIdentityAsync(SigningOptions options, CancellationToken ct) =>
        MacSign.Signing.Azure.AzureIdentity.DescribeAsync(options, ct);

    public virtual VerifyReport Verify(string filePath) => SignatureVerifier.Verify(filePath);

    /// <summary>Strip a file's Authenticode signature in place. No-throw (like Verify):
    /// IO/format failures come back as Error rather than an exception.</summary>
    public virtual RemoveOutcome Remove(string filePath)
    {
        try { return new RemoveOutcome(SignatureRemover.Remove(filePath), null); }
        catch (Exception ex) { return new RemoveOutcome(false, ex.Message); }
    }
}
