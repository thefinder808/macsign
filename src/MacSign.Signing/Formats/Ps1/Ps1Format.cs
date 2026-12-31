using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using MacSign.Signing.Cms;

namespace MacSign.Signing.Formats.Ps1;

/// <summary>
/// Authenticode signing for PowerShell scripts (<c>.ps1</c>). The digest is
/// <c>SHA-256(UTF-16LE(content))</c> with the signature block stripped and the
/// byte-order mark included iff the file had one (verified to match osslsigncode /
/// Windows). The signature is appended as a <c># SIG #</c> base64 comment block.
/// </summary>
internal sealed partial class Ps1Format : ISignatureFormat
{
    private const string Begin = "# SIG # Begin signature block";
    private const string End = "# SIG # End signature block";

    public bool CanHandle(string path) =>
        Path.GetExtension(path).Equals(".ps1", StringComparison.OrdinalIgnoreCase);

    public byte[] ComputeDigest(byte[] fileBytes)
    {
        // Strict: bytes that aren't valid in the script's encoding would all decode to the same
        // replacement character, so a later change to one of them would go unnoticed.
        Script script;
        try { script = Decode(fileBytes, strict: true); }
        catch (DecoderFallbackException)
        {
            throw new InvalidDataException(
                "the script isn't saved as UTF-8 or UTF-16 (it may use an older Windows code page). " +
                "Save it as UTF-8 with BOM first.");
        }
        string content = StripSignatureBlock(script.Text);

        byte[] utf16 = Encoding.Unicode.GetBytes(content); // UTF-16LE, no BOM
        byte[] toHash = script.HasBom ? [0xFF, 0xFE, .. utf16] : utf16;
        return SHA256.HashData(toHash);
    }

    public byte[] BuildSpcIndirectData(byte[] fileDigest) =>
        SpcEncoder.BuildScriptIndirectData(fileDigest);

    public byte[] Embed(byte[] fileBytes, byte[] pkcs7Der)
    {
        var script = Decode(fileBytes);

        // Verifiers look for this line to find where the signed content ends, so a script that
        // already contains it (quoted in a string, or left over from a damaged block) can't
        // carry a readable signature.
        if (AnyMarkerRegex().IsMatch(script.Text))
            throw new InvalidDataException(
                $"the script already contains the line \"{Begin}\" without a readable signature. " +
                "Remove or change that line, then sign it again.");

        var sb = new StringBuilder();
        sb.Append("\r\n").Append(Begin).Append("\r\n");
        string b64 = Convert.ToBase64String(pkcs7Der);
        for (int i = 0; i < b64.Length; i += 64)
            sb.Append("# ").Append(b64, i, Math.Min(64, b64.Length - i)).Append("\r\n");
        sb.Append(End).Append("\r\n");

        // The block is appended in the file's own encoding so the file stays valid.
        byte[] block = script.Encoding.GetBytes(sb.ToString());
        return [.. fileBytes, .. block];
    }

    public bool TryExtractSignature(byte[] fileBytes, out byte[] pkcs7Der)
    {
        pkcs7Der = [];
        // The same block the digest leaves out. Finding it any other way would let a second,
        // slightly different marker hide code from the digest.
        string text = Decode(fileBytes).Text;
        if (FindBlock(text) is not { Body: { } body })
            return false;

        var sb = new StringBuilder();
        // The block is left out of the digest, so nothing in it may be executable. PowerShell
        // ends a comment at CR, LF or CRLF; every line must be a comment of its own.
        foreach (var line in body.Split(["\r\n", "\n", "\r"], StringSplitOptions.None))
        {
            if (line.Length == 0) continue;
            if (line[0] != '#') return false;
            sb.Append(line[1..].Trim());
        }

        try
        {
            pkcs7Der = Convert.FromBase64String(sb.ToString());
            return pkcs7Der.Length > 0;
        }
        catch
        {
            return false;
        }
    }

    public bool TryRemoveSignature(byte[] fileBytes, out byte[] unsignedBytes)
    {
        var script = Decode(fileBytes);
        // Cut the block out of the original bytes rather than re-encoding the decoded text:
        // a script in an older Windows code page doesn't survive a round trip through UTF-8.
        // The markers are ASCII, so reading an 8-bit file as Latin-1 (one char per byte) finds
        // them at their exact byte positions; UTF-16 is two bytes per char.
        int bomLength = script.HasBom ? LeadingBomLength(fileBytes) : 0;
        bool utf16 = script.Encoding is UnicodeEncoding;
        string text = utf16 ? script.Text : Encoding.Latin1.GetString(fileBytes, bomLength, fileBytes.Length - bomLength);
        int width = utf16 ? 2 : 1;

        var (contentEnd, trailingStart, _) = FindBlock(text);
        if (contentEnd == text.Length)
        {
            unsignedBytes = fileBytes; // no signature block present
            return false;
        }

        unsignedBytes =
        [
            .. fileBytes[..(bomLength + contentEnd * width)],
            .. fileBytes[Math.Min(bomLength + trailingStart * width, fileBytes.Length)..],
        ];
        return true;
    }

    // The signed content is everything except the signature block, and the block must be
    // the file's tail. We hash the content before it — and, if anything but whitespace
    // follows the End marker (post-signing tampering: code injected after the block, or a
    // grafted second block), we fold that trailing region back into the hashed content so
    // the digest no longer matches and verification fails. A legitimate block is followed
    // only by its own line ending, which is whitespace and hashes away, so genuinely signed
    // scripts round-trip unchanged. Without this, trailing PowerShell executes yet sits
    // outside the digest, and the verifier would call a tampered script VALID.
    private static string StripSignatureBlock(string text)
    {
        var (contentEnd, trailingStart, _) = FindBlock(text);
        return text[..contentEnd] + text[trailingStart..];
    }

    /// <summary>Where the content before the signature block ends, and where content after it
    /// starts (the end of the text when only whitespace follows). Both are the text's length
    /// when there is no block. Body is the text between the marker lines, or null when the
    /// block is missing or has no End.</summary>
    private static (int ContentEnd, int TrailingStart, string? Body) FindBlock(string text)
    {
        var begin = BeginRegex().Match(text);
        if (!begin.Success)
            return (text.Length, text.Length, null); // unsigned

        int bodyStart = begin.Index + begin.Length;
        int endMarker = text.IndexOf(End, bodyStart, StringComparison.Ordinal);
        if (endMarker < 0)
            return (begin.Index, text.Length, null); // Begin with no End: malformed block, nothing trustworthy follows

        int after = endMarker + End.Length;
        return (begin.Index, string.IsNullOrWhiteSpace(text[after..]) ? text.Length : after, text[bodyStart..endMarker]);
    }

    private static int LeadingBomLength(byte[] b) =>
        b.Length >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF ? 3
        : b.Length >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF)) ? 2
        : 0;

    private readonly record struct Script(string Text, bool HasBom, Encoding Encoding);

    private static Script Decode(byte[] bytes, bool strict = false)
    {
        var utf8 = new UTF8Encoding(false, strict);
        var utf16 = new UnicodeEncoding(false, false, strict);
        var utf16be = new UnicodeEncoding(true, false, strict);
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            return new(utf16.GetString(bytes, 2, bytes.Length - 2), true, utf16);
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            return new(utf16be.GetString(bytes, 2, bytes.Length - 2), true, utf16be);
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            return new(utf8.GetString(bytes, 3, bytes.Length - 3), true, utf8);
        return new(utf8.GetString(bytes), false, utf8);
    }

    // The marker has a line to itself.
    [GeneratedRegex(@"(?:\A|\r?\n)# SIG # Begin signature block\r?\n")]
    private static partial Regex BeginRegex();

    // Anything another verifier might take for the marker.
    [GeneratedRegex(@"(?:\A|[\r\n])# SIG # Begin signature block")]
    private static partial Regex AnyMarkerRegex();
}
