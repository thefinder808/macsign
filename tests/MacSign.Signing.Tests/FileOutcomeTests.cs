using System.Buffers.Binary;
using System.Text;
using MacSign.Signing.Cms;
using MacSign.Signing.Credentials;
using MacSign.Signing.Verification;

namespace MacSign.Signing.Tests;

/// <summary>
/// What a run reports about each file, and the inputs that used to be reported as signed
/// when they weren't (or had their existing signature replaced).
/// </summary>
public sealed class FileOutcomeTests : IDisposable
{
    private readonly TempDir _tmp = new();
    private readonly SigningOptions _options;

    public FileOutcomeTests() => _options = new SigningOptions
    {
        CertMode = CertMode.Pfx, PfxPath = TestCerts.CreatePfx(_tmp.Path), Secret = TestCerts.Password,
    };

    public void Dispose() => _tmp.Dispose();

    private Task<SignResult> SignAsync(string file, bool all = false, IProgress<string>? log = null)
    {
        var o = _options with { SignAllSignableFiles = all };
        return AuthenticodeSigner.TryCreate(o, out _)!.SignAsync(_tmp.Path, file, o, log);
    }

    private string Script(byte[] content, string name = "x.ps1")
    {
        var path = Path.Combine(_tmp.Path, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    [Fact]
    public async Task Reports_a_signed_file_then_an_already_signed_one()
    {
        var dll = FixturePe.CopyToTemp(_tmp.Path);

        var first = Assert.Single((await SignAsync(dll)).Files);
        Assert.Equal(SignedFileOutcome.Signed, first.Outcome);
        Assert.Equal("CN=MacSign Test", first.Signer);
        Assert.False(first.Timestamped);   // no timestamp server was given

        var second = Assert.Single((await SignAsync(dll)).Files);
        Assert.Equal(SignedFileOutcome.AlreadySigned, second.Outcome);
    }

    [Fact]
    public async Task Warns_about_a_file_changed_after_it_was_signed()
    {
        var dll = FixturePe.CopyToTemp(_tmp.Path);
        await SignAsync(dll);
        var bytes = File.ReadAllBytes(dll);
        bytes[0x50] ^= 1;   // DOS stub: covered by the digest, not used by the parser
        File.WriteAllBytes(dll, bytes);

        var result = await SignAsync(dll);

        Assert.False(result.Success);   // asked for this one file, so this isn't a success
        Assert.Contains("changed after it was signed", result.Error);
        Assert.Equal(SignedFileOutcome.AlreadySignedButAltered, Assert.Single(result.Files).Outcome);
        Assert.True(SignatureVerifier.Verify(dll).Altered);
        Assert.Equal(bytes, File.ReadAllBytes(dll));

        var log = new ListProgress();
        var folder = await SignAsync(dll, all: true, log);
        Assert.Contains(log.Messages, m => m.StartsWith("WARNING", StringComparison.Ordinal));
        Assert.True(folder.Success, folder.Error);   // a folder run warns and carries on
        Assert.Equal(SignedFileOutcome.AlreadySignedButAltered, Assert.Single(folder.Files).Outcome);
    }

    [Fact]
    public async Task A_signature_followed_by_extra_data_is_never_replaced()
    {
        var dll = FixturePe.CopyToTemp(_tmp.Path);
        await SignAsync(dll);
        byte[] payload = [.. "self-extracting payload"u8];
        using (var f = File.Open(dll, FileMode.Append)) f.Write(payload);
        var before = File.ReadAllBytes(dll);

        var result = await SignAsync(dll);

        Assert.False(result.Success);
        Assert.Equal(SignedFileOutcome.AlreadySignedButAltered, Assert.Single(result.Files).Outcome);
        Assert.Equal(before, File.ReadAllBytes(dll));
        Assert.True(SignatureVerifier.Verify(dll).IsSigned);

        // The advice in the error works: remove, then sign. The payload doesn't move, because
        // self-extracting installers find it by file offset.
        Assert.True(SignatureRemover.Remove(dll));
        Assert.False(SignatureVerifier.Verify(dll).IsSigned);
        Assert.True((await SignAsync(dll)).Success);
        Assert.True(SignatureVerifier.Verify(dll).SignatureValid);
        Assert.Equal(payload, File.ReadAllBytes(dll)[(before.Length - payload.Length)..before.Length]);
    }

    [Fact]
    public async Task An_untouched_signature_in_an_unusual_position_is_not_called_altered()
    {
        // A table that doesn't start on an 8-byte boundary isn't one we'd write, but the content
        // still matches what was signed, so it must not be reported as changed.
        var dll = FixturePe.CopyToTemp(_tmp.Path);
        byte[] image = [.. File.ReadAllBytes(dll), .. new byte[8 - (int)(new FileInfo(dll).Length % 8)], 0];
        var pe = new Formats.Pe.PeFormat();
        using var credential = new PfxCredentialSigner(_options.PfxPath!, _options.Secret);

        async Task<byte[]> SignedOver(byte[] digest)
        {
            var cms = await new AuthenticodeCmsBuilder().BuildAsync(
                pe.BuildSpcIndirectData(digest), credential, _options, default);
            byte[] file = [.. image, .. new byte[8], .. cms];
            int dir = Formats.Pe.PeLayout.Parse(file).CertDirEntryOffset;
            BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(dir, 4), image.Length);
            BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(dir + 4, 4), 8 + cms.Length);
            return file;
        }

        // The digest leaves the table out, so it can be read off a first draft.
        var draft = await SignedOver(new byte[32]);
        File.WriteAllBytes(dll, await SignedOver(((Formats.ISignatureFormat)pe).DigestOutsideMisplacedSignature(draft)!));

        Assert.False(Formats.Pe.PeLayout.Parse(File.ReadAllBytes(dll)).HasCertTable);
        var report = SignatureVerifier.Verify(dll);
        Assert.False(report.Altered);
        Assert.False(report.SignatureValid);   // nor vouched for
        Assert.True(report.Broken);
        Assert.True(report.Misplaced);
        Assert.Equal(SignedFileOutcome.AlreadySignedButUnverifiable, Assert.Single((await SignAsync(dll)).Files).Outcome);
    }

    [Theory]
    [InlineData(true)]    // the signature value
    [InlineData(false)]   // cut short, so it can't be read at all
    public async Task A_damaged_signature_is_not_passed_off_as_signed(bool flip)
    {
        var script = Script("Write-Host hi\r\n"u8.ToArray());
        await SignAsync(script);
        Assert.True(new Formats.Ps1.Ps1Format().TryExtractSignature(File.ReadAllBytes(script), out var cms));
        SignatureRemover.Remove(script);
        if (flip) cms[^5] ^= 1; else cms = cms[..^40];
        File.WriteAllBytes(script, new Formats.Ps1.Ps1Format().Embed(File.ReadAllBytes(script), cms));

        var result = await SignAsync(script);
        Assert.False(result.Success);
        Assert.Equal(SignedFileOutcome.AlreadySignedButUnverifiable, Assert.Single(result.Files).Outcome);
        var report = SignatureVerifier.Verify(script);
        Assert.True(report.IsSigned);   // so the app offers to remove it
        Assert.False(report.SignatureValid);
        Assert.True(SignatureRemover.Remove(script));
        Assert.True((await SignAsync(script)).Success);
    }

    [Fact]
    public async Task Bytes_hidden_beside_a_signature_moved_into_the_image_are_never_valid()
    {
        var dll = FixturePe.CopyToTemp(_tmp.Path);
        await SignAsync(dll);
        var signed = File.ReadAllBytes(dll);
        var layout = Formats.Pe.PeLayout.Parse(signed);
        byte[] table = signed[layout.CertTableOffset..];
        const int at = 0x200;   // the first section's raw data

        byte[] forged = [.. signed[..at], .. table, .. new byte[64], .. signed[at..layout.CertTableOffset]];
        BinaryPrimitives.WriteInt32LittleEndian(forged.AsSpan(layout.CertDirEntryOffset, 4), at);
        BinaryPrimitives.WriteInt32LittleEndian(forged.AsSpan(layout.CertDirEntryOffset + 4, 4), table.Length + 64);
        File.WriteAllBytes(dll, forged);

        var report = SignatureVerifier.Verify(dll);
        Assert.True(report.IsSigned);
        Assert.False(report.SignatureValid);
        Assert.False((await SignAsync(dll)).Success);
    }

    [Fact]
    public async Task Signing_everything_ignores_macos_companion_files()
    {
        var dll = FixturePe.CopyToTemp(_tmp.Path);
        File.WriteAllBytes(Path.Combine(_tmp.Path, "._MacSign.Fixture.dll"), new byte[4096]);

        var result = await SignAsync(dll, all: true);

        Assert.True(result.Success, result.Error);
        Assert.Equal(dll, Assert.Single(result.Files).Path);
    }

    [Fact]
    public async Task A_script_containing_the_signature_marker_is_refused_unchanged()
    {
        var content = Encoding.UTF8.GetBytes("$m = '\n# SIG # Begin signature block\n'\nWrite-Host hi\n");
        var script = Script(content);

        var result = await SignAsync(script);

        Assert.False(result.Success);
        Assert.Contains("Begin signature block", result.Error);
        Assert.Equal(content, File.ReadAllBytes(script));
    }

    public static TheoryData<byte[]> Encodings => new()
    {
        Encoding.UTF8.GetBytes("Write-Host 'Caf\u00e9'\r\n"),
        (byte[])[0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("Write-Host 'Caf\u00e9'\r\n")],
        (byte[])[0xFF, 0xFE, .. Encoding.Unicode.GetBytes("Write-Host 'Caf\u00e9'\r\n")],
        (byte[])[0xFE, 0xFF, .. Encoding.BigEndianUnicode.GetBytes("Write-Host 'Caf\u00e9'\r\n")],
    };

    [Theory]
    [MemberData(nameof(Encodings))]
    public async Task Removing_a_script_signature_restores_the_original_bytes(byte[] original)
    {
        var script = Script(original);
        Assert.True((await SignAsync(script)).Success);
        Assert.True(SignatureVerifier.Verify(script).SignatureValid);

        Assert.True(SignatureRemover.Remove(script));

        Assert.Equal(original, File.ReadAllBytes(script));
    }

    /// <summary>What an older MacSign or another tool leaves behind: a block on a script that
    /// this version would refuse to sign.</summary>
    private static byte[] WithBlockFrom(byte[] signedAscii, byte[] script)
    {
        var text = Encoding.Latin1.GetString(signedAscii);
        return [.. script, .. Encoding.Latin1.GetBytes(text[text.IndexOf("\r\n# SIG # Begin", StringComparison.Ordinal)..])];
    }

    [Fact]
    public async Task A_script_in_an_older_code_page_is_refused_and_never_called_valid()
    {
        // Every invalid byte decodes to the same character, so changing 'é' to 'è' used to go
        // unnoticed.
        byte[] original = Encoding.Latin1.GetBytes("Write-Host 'Caf\u00e9'\r\n");
        var script = Script(original);

        var result = await SignAsync(script);

        Assert.False(result.Success);
        Assert.Contains("UTF-8", result.Error);
        Assert.Equal(original, File.ReadAllBytes(script));

        var ascii = Script("Write-Host 1\r\n"u8.ToArray(), "ascii.ps1");
        await SignAsync(ascii);
        File.WriteAllBytes(script, WithBlockFrom(File.ReadAllBytes(ascii), original));
        var report = SignatureVerifier.Verify(script);
        Assert.True(report.IsSigned);
        Assert.False(report.SignatureValid);
        Assert.NotNull(report.Error);
        var again = await SignAsync(script);
        Assert.False(again.Success);
        Assert.Equal(SignedFileOutcome.AlreadySignedButUnverifiable, Assert.Single(again.Files).Outcome);

        // Removing the signature still gives the original bytes back.
        Assert.True(SignatureRemover.Remove(script));
        Assert.Equal(original, File.ReadAllBytes(script));
    }

    [Theory]
    [InlineData("# SIG # Begin signature block x\r\ncalc")]   // not quite the marker
    [InlineData("# SIG # Begin signature block\r\ncalc")]
    [InlineData("# SIG # Begin signature block\rcalc")]
    public async Task A_command_behind_a_decoy_marker_is_never_valid(string decoy)
    {
        var script = Script("Write-Host hi\r\n"u8.ToArray());
        await SignAsync(script);
        File.WriteAllText(script, File.ReadAllText(script).Replace(
            "\r\n# SIG # Begin", "\r\n" + decoy + "\r\n# SIG # Begin", StringComparison.Ordinal));

        Assert.False(SignatureVerifier.Verify(script).SignatureValid);
        Assert.False((await SignAsync(script)).Success);
    }

    [Theory]
    [InlineData("calc\r\n# SIG # End")]
    [InlineData("# \rcalc\r\n# SIG # End")]   // PowerShell ends a comment at a lone CR
    [InlineData("calc\r# SIG # End")]
    public async Task A_command_inside_the_signature_block_is_never_valid(string injected)
    {
        var script = Script("Write-Host hi\r\n"u8.ToArray());
        await SignAsync(script);
        Assert.True(SignatureVerifier.Verify(script).SignatureValid);

        // Turn the base64 padding into data, so the extra letters stay decodable.
        var text = File.ReadAllText(script);
        var end = text.IndexOf("# SIG # End", StringComparison.Ordinal);
        var body = text[..end].TrimEnd('\r', '\n').TrimEnd('=');
        while (body[(body.LastIndexOf("\n# ", StringComparison.Ordinal) + 3)..].Length % 4 != 0) body += "A";
        File.WriteAllText(script, body + "\r\n" + injected + text[(end + "# SIG # End".Length)..]);

        Assert.False(SignatureVerifier.Verify(script).SignatureValid);
        Assert.False((await SignAsync(script)).Success);
    }
}
