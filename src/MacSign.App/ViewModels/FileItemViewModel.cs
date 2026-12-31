using System;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using MacSign.App.Services;

namespace MacSign.App.ViewModels;

/// <summary>One row in the Sign files list.</summary>
public partial class FileItemViewModel : ObservableObject
{
    public string Path { get; }
    public string Name { get; }
    public string Ext { get; }       // lowercase, no dot (exe/dll/sys/msi/ps1)
    public string SizeText { get; }

    public FileItemViewModel(string path, bool isSigned, long sizeBytes, SignatureProblem problem = SignatureProblem.None)
    {
        Path = path;
        Name = System.IO.Path.GetFileName(path);
        Ext = System.IO.Path.GetExtension(path).TrimStart('.').ToLowerInvariant();
        SizeText = FormatSize(sizeBytes);
        _isSigned = isSigned;
        Problem = problem;
        // Pre-signed files start deselected; unsigned start selected (the common case).
        _isSelected = !isSigned;
    }

    /// <summary>What is wrong with the signature the file came with, if anything.</summary>
    public SignatureProblem Problem { get; }
    private bool HasProblem => Problem != SignatureProblem.None;

    public string ProblemText => Problem == SignatureProblem.Altered ? "Changed after signing" : "Signature not confirmed";
    public string ProblemTip => Problem == SignatureProblem.Altered
        ? "This file was changed after it was signed, so Windows will reject its signature. " +
          "To sign it again, remove the signature on the Verify screen first."
        : "This file has a signature that MacSign can’t confirm. Open it on the Verify screen to see why " +
          "before removing it: the signature may still be good on Windows.";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSelectable), nameof(RowOpacity), nameof(ShowProblemPill),
        nameof(ShowSignedPill), nameof(ShowUnsignedText), nameof(ShowCheckbox))]
    private bool _isSigned;

    [ObservableProperty] private bool _isSelected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSelectable), nameof(ShowCheckbox), nameof(ShowProblemPill),
        nameof(ShowSpinner), nameof(ShowDoneCheck),
        nameof(ShowDonePill), nameof(ShowUnsignedText), nameof(ShowSigningText),
        nameof(ShowRemove))]
    private FileRunState _runState;

    /// <summary>Only unsigned, not-yet-run files can be checked.</summary>
    public bool IsSelectable => !IsSigned && RunState == FileRunState.None;
    public double RowOpacity => IsSigned && !HasProblem ? 0.6 : 1.0;

    // ── checkbox column content ──
    public bool ShowCheckbox => IsSelectable;
    public bool ShowSpinner => RunState == FileRunState.Signing;
    public bool ShowDoneCheck => RunState == FileRunState.Done || (IsSigned && !HasProblem);

    // ── status column content ──
    public bool ShowSignedPill => IsSigned && !HasProblem && RunState == FileRunState.None;  // pre-existing
    public bool ShowProblemPill => IsSigned && HasProblem && RunState == FileRunState.None;
    public bool ShowDonePill => RunState == FileRunState.Done;                // "Signed now"
    public bool ShowSigningText => RunState == FileRunState.Signing;          // "Signing…"
    public bool ShowUnsignedText => !IsSigned && RunState == FileRunState.None;

    /// <summary>The ✕ remove affordance is allowed on any row except one mid-sign
    /// (hover reveal is handled by a style class on the row, not this gate).</summary>
    public bool ShowRemove => RunState != FileRunState.Signing;

    private static string FormatSize(long bytes)
    {
        if (bytes <= 0) return "0 KB";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:0.#} KB";
        return $"{bytes / (1024.0 * 1024.0):0.#} MB";
    }
}
