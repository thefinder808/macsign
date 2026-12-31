using System;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;

namespace MacSign.App.ViewModels;

/// <summary>One row in the Sign files list.</summary>
public partial class FileItemViewModel : ObservableObject
{
    public string Path { get; }
    public string Name { get; }
    public string Ext { get; }       // lowercase, no dot (exe/dll/sys/msi/ps1)
    public string SizeText { get; }

    public FileItemViewModel(string path, bool isSigned, long sizeBytes, bool isAltered = false)
    {
        Path = path;
        Name = System.IO.Path.GetFileName(path);
        Ext = System.IO.Path.GetExtension(path).TrimStart('.').ToLowerInvariant();
        SizeText = FormatSize(sizeBytes);
        _isSigned = isSigned;
        IsAltered = isAltered;
        // Pre-signed files start deselected; unsigned start selected (the common case).
        _isSelected = !isSigned;
    }

    /// <summary>Signed, but changed since: Windows will reject the signature.</summary>
    public bool IsAltered { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSelectable), nameof(RowOpacity), nameof(ShowAlteredPill),
        nameof(ShowSignedPill), nameof(ShowUnsignedText), nameof(ShowCheckbox))]
    private bool _isSigned;

    [ObservableProperty] private bool _isSelected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSelectable), nameof(ShowCheckbox), nameof(ShowAlteredPill),
        nameof(ShowSpinner), nameof(ShowDoneCheck),
        nameof(ShowDonePill), nameof(ShowUnsignedText), nameof(ShowSigningText),
        nameof(ShowRemove))]
    private FileRunState _runState;

    /// <summary>Only unsigned, not-yet-run files can be checked.</summary>
    public bool IsSelectable => !IsSigned && RunState == FileRunState.None;
    public double RowOpacity => IsSigned && !IsAltered ? 0.6 : 1.0;

    // ── checkbox column content ──
    public bool ShowCheckbox => IsSelectable;
    public bool ShowSpinner => RunState == FileRunState.Signing;
    public bool ShowDoneCheck => RunState == FileRunState.Done || (IsSigned && !IsAltered);

    // ── status column content ──
    public bool ShowSignedPill => IsSigned && !IsAltered && RunState == FileRunState.None;  // pre-existing
    public bool ShowAlteredPill => IsSigned && IsAltered && RunState == FileRunState.None;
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
