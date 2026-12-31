using System.Text;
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

        var log = new ListProgress();
        var result = await SignAsync(dll, log: log);

        Assert.Equal(SignedFileOutcome.AlreadySignedButAltered, Assert.Single(result.Files).Outcome);
        Assert.Contains(log.Messages, m => m.StartsWith("WARNING", StringComparison.Ordinal));
        Assert.Equal(bytes, File.ReadAllBytes(dll));
    }

    [Fact]
    public async Task A_signature_followed_by_extra_data_is_never_replaced()
    {
        var dll = FixturePe.CopyToTemp(_tmp.Path);
        await SignAsync(dll);
        using (var f = File.Open(dll, FileMode.Append)) f.Write(new byte[16]);
        var before = File.ReadAllBytes(dll);

        var result = await SignAsync(dll);

        Assert.NotEqual(SignedFileOutcome.Signed, Assert.Single(result.Files).Outcome);
        Assert.Equal(before, File.ReadAllBytes(dll));
        Assert.True(SignatureVerifier.Verify(dll).IsSigned);
        Assert.Throws<InvalidDataException>(() => SignatureRemover.Remove(dll));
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
        Encoding.Latin1.GetBytes("Write-Host 'Caf\u00e9'\r\n"),                                  // Windows code page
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
}
