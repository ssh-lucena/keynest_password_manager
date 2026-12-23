using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vault.Core.Exceptions;
using Vault.Core.Interfaces;
using Vault.Core.Models;
using Vault.Core.Services;
using Vault.Security;
using Vault.Storage;

namespace Vault.Tests.Security;

public sealed class VaultServiceAndStorageTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _vaultPath;

    public VaultServiceAndStorageTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"VaultTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _vaultPath = Path.Combine(_tempDir, "vault.dat");
    }

    [Fact]
    public async Task CreateAndUnlock_ValidMasterPassword_SucceedsAndLocksCleanly()
    {
        VaultService service = CreateService();
        byte[] password = "minha-senha-mestra-super-forte"u8.ToArray();

        await service.CreateVaultAsync(password);

        Assert.True(service.VaultExists());
        string rawFile = await File.ReadAllTextAsync(_vaultPath);
        Assert.DoesNotContain("minha-senha-mestra-super-forte", rawFile, StringComparison.Ordinal);

        // Nenhum arquivo temporário deve sobrar após escrita atômica.
        Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp"));

        using VaultSession session = await service.UnlockVaultAsync(password);
        Assert.True(session.IsUnlocked);
        Assert.Equal(0, session.CredentialCount);

        session.Lock();
        Assert.False(session.IsUnlocked);
    }

    [Fact]
    public async Task Unlock_WrongMasterPassword_ThrowsVaultAuthenticationException()
    {
        VaultService service = CreateService();
        await service.CreateVaultAsync("senha-correta-123456"u8.ToArray());

        await Assert.ThrowsAsync<VaultAuthenticationException>(() =>
            service.UnlockVaultAsync("senha-errada-1234567"u8.ToArray()));
    }

    [Fact]
    public async Task CreateVault_WhenAlreadyExists_ThrowsVaultAlreadyExistsException()
    {
        VaultService service = CreateService();
        await service.CreateVaultAsync("senha-correta-123456"u8.ToArray());

        await Assert.ThrowsAsync<VaultAlreadyExistsException>(() =>
            service.CreateVaultAsync("outra-senha-12345678"u8.ToArray()));
    }

    [Fact]
    public async Task Unlock_TamperedKdfMetadata_FailsAuthenticationViaAad()
    {
        VaultService service = CreateService();
        byte[] password = "senha-correta-123456"u8.ToArray();
        await service.CreateVaultAsync(password);

        // Altera iterations mantendo um JSON estruturalmente válido; o AAD deve detectar a adulteração.
        var storage = new VaultStorage(_vaultPath);
        VaultEnvelope envelope = await storage.LoadAsync();
        envelope.Kdf.Iterations += 1;
        await storage.SaveAsync(envelope);

        await Assert.ThrowsAsync<VaultAuthenticationException>(() =>
            service.UnlockVaultAsync(password));
    }

    [Fact]
    public async Task Unlock_TamperedPayloadCiphertext_FailsAuthentication()
    {
        VaultService service = CreateService();
        byte[] password = "senha-correta-123456"u8.ToArray();
        await service.CreateVaultAsync(password);

        var storage = new VaultStorage(_vaultPath);
        VaultEnvelope envelope = await storage.LoadAsync();
        byte[] payloadBytes = Convert.FromBase64String(envelope.Payload.CiphertextBase64);
        payloadBytes[0] ^= 0xFF;
        envelope.Payload.CiphertextBase64 = Convert.ToBase64String(payloadBytes);
        await storage.SaveAsync(envelope);

        await Assert.ThrowsAsync<VaultAuthenticationException>(() =>
            service.UnlockVaultAsync(password));
    }

    [Fact]
    public async Task SaveAsync_InvalidEnvelope_DoesNotOverwriteExistingVault()
    {
        VaultService service = CreateService();
        byte[] password = "senha-correta-123456"u8.ToArray();
        await service.CreateVaultAsync(password);

        byte[] originalContent = await File.ReadAllBytesAsync(_vaultPath);

        var storage = new VaultStorage(_vaultPath);
        var corrupted = new VaultEnvelope { Format = "INVALID" };

        await Assert.ThrowsAsync<VaultCorruptedException>(() => storage.SaveAsync(corrupted));

        byte[] afterContent = await File.ReadAllBytesAsync(_vaultPath);
        Assert.Equal(originalContent, afterContent);
    }

    [Fact]
    public async Task LoadAsync_CorruptedJson_ThrowsVaultCorruptedException()
    {
        await File.WriteAllTextAsync(_vaultPath, "{ json-quebrado", Encoding.UTF8);
        var storage = new VaultStorage(_vaultPath);

        await Assert.ThrowsAsync<VaultCorruptedException>(() => storage.LoadAsync());
    }

    [Fact]
    public async Task LoadAsync_UnsupportedSchemaVersion_ThrowsVaultCorruptedException()
    {
        var envelope = new VaultEnvelope
        {
            SchemaVersion = 99
        };
        await File.WriteAllTextAsync(_vaultPath, JsonSerializer.Serialize(envelope), Encoding.UTF8);
        var storage = new VaultStorage(_vaultPath);

        await Assert.ThrowsAsync<VaultCorruptedException>(() => storage.LoadAsync());
    }

    private VaultService CreateService()
    {
        return new VaultService(
            new FastTestKdfService(),
            new EncryptionService(),
            new VaultStorage(_vaultPath));
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private sealed class FastTestKdfService : IKeyDerivationService
    {
        private readonly KeyDerivationService _inner = new();

        public KdfParameters CreateDefaultParameters() => new()
        {
            Algorithm = VaultFormatConstants.Argon2IdAlgorithm,
            Version = VaultFormatConstants.Argon2Version,
            MemoryKiB = VaultFormatConstants.MinMemoryKiB,
            Iterations = 1,
            Parallelism = 1,
            SaltBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(VaultFormatConstants.SaltSizeBytes))
        };

        public byte[] DeriveKey(ReadOnlySpan<byte> masterPasswordUtf8, KdfParameters parameters) =>
            _inner.DeriveKey(masterPasswordUtf8, parameters);
    }
}
