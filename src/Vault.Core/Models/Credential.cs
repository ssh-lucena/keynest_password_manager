namespace Vault.Core.Models;

/// <summary>
/// Representa uma credencial armazenada dentro do payload criptografado do cofre.
/// As operações completas de CRUD serão implementadas na próxima etapa do MVP.
/// </summary>
public sealed class Credential
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Title { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string? Url { get; set; }
    public string? Notes { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}
