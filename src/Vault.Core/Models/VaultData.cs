namespace Vault.Core.Models;

/// <summary>
/// Estrutura de dados em texto claro que é serializada em JSON e protegida pela DEK via AES-256-GCM.
/// </summary>
public sealed class VaultData
{
    public int SchemaVersion { get; set; } = VaultFormatConstants.CurrentSchemaVersion;
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public List<Credential> Credentials { get; set; } = [];
}
