using System.Security.Cryptography;
using Vault.Core.Models;

namespace Vault.Core.Services;

/// <summary>
/// Representa uma sessão de cofre desbloqueada em memória.
/// Chame <see cref="Lock"/> ou <see cref="Dispose"/> para encerrar a sessão e zerar a DEK.
/// </summary>
public sealed class VaultSession : IDisposable
{
    private byte[]? _dek;
    private VaultEnvelope? _envelope;
    private VaultData? _data;
    private bool _disposed;

    internal VaultSession(byte[] dek, VaultEnvelope envelope, VaultData data)
    {
        ArgumentNullException.ThrowIfNull(dek);
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(data);

        _dek = dek;
        _envelope = envelope;
        _data = data;
    }

    public bool IsUnlocked => !_disposed && _dek is not null;

    public VaultEnvelope Envelope
    {
        get
        {
            ThrowIfLocked();
            return _envelope!;
        }
    }

    public int CredentialCount
    {
        get
        {
            ThrowIfLocked();
            return _data!.Credentials.Count;
        }
    }

    public DateTimeOffset CreatedAtUtc
    {
        get
        {
            ThrowIfLocked();
            return _data!.CreatedAtUtc;
        }
    }

    /// <summary>
    /// Bloqueia o cofre imediatamente, zerando a DEK em memória e descartando as referências aos dados.
    /// Nota: strings gerenciadas já alocadas pelo GC em .NET só são efetivamente coletadas pelo runtime.
    /// </summary>
    public void Lock() => Dispose();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        if (_dek is not null)
        {
            CryptographicOperations.ZeroMemory(_dek);
            _dek = null;
        }

        _data?.Credentials.Clear();
        _data = null;
        _envelope = null;
        _disposed = true;
    }

    private void ThrowIfLocked()
    {
        ObjectDisposedException.ThrowIf(_disposed || _dek is null, this);
    }
}
