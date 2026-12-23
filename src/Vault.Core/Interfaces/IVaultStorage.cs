using Vault.Core.Models;

namespace Vault.Core.Interfaces;

/// <summary>
/// Contrato responsável pela persistência segura e validação estrutural do envelope do cofre.
/// </summary>
public interface IVaultStorage
{
    string VaultFilePath { get; }
    bool Exists();
    Task SaveAsync(VaultEnvelope envelope, CancellationToken cancellationToken = default);
    Task<VaultEnvelope> LoadAsync(CancellationToken cancellationToken = default);
}
