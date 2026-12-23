using System.Security.Cryptography;
using Vault.Core.Exceptions;
using Vault.Core.Models;
using Vault.Security;

namespace Vault.Tests.Security;

public sealed class KeyDerivationServiceTests
{
    private readonly KeyDerivationService _kdf = new();

    private static KdfParameters CreateFastTestParameters() => new()
    {
        Algorithm = VaultFormatConstants.Argon2IdAlgorithm,
        Version = VaultFormatConstants.Argon2Version,
        MemoryKiB = VaultFormatConstants.MinMemoryKiB,
        Iterations = 1,
        Parallelism = 1,
        SaltBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(VaultFormatConstants.SaltSizeBytes))
    };

    [Fact]
    public void DeriveKey_SamePasswordAndParams_ReturnsSame256BitKey()
    {
        KdfParameters parameters = CreateFastTestParameters();
        byte[] password = "senha-mestra-de-teste-forte"u8.ToArray();

        byte[] key1 = _kdf.DeriveKey(password, parameters);
        byte[] key2 = _kdf.DeriveKey(password, parameters);

        Assert.Equal(VaultFormatConstants.KeySizeBytes, key1.Length);
        Assert.Equal(key1, key2);
    }

    [Fact]
    public void DeriveKey_DifferentSalts_ProduceDifferentKeys()
    {
        KdfParameters params1 = CreateFastTestParameters();
        KdfParameters params2 = CreateFastTestParameters();
        byte[] password = "senha-mestra-de-teste-forte"u8.ToArray();

        byte[] key1 = _kdf.DeriveKey(password, params1);
        byte[] key2 = _kdf.DeriveKey(password, params2);

        Assert.NotEqual(key1, key2);
    }

    [Fact]
    public void CreateDefaultParameters_GeneratesValidVersionedConfigWithRandomSalt()
    {
        KdfParameters p1 = _kdf.CreateDefaultParameters();
        KdfParameters p2 = _kdf.CreateDefaultParameters();

        Assert.Equal(VaultFormatConstants.Argon2IdAlgorithm, p1.Algorithm);
        Assert.Equal(VaultFormatConstants.Argon2Version, p1.Version);
        Assert.Equal(VaultFormatConstants.DefaultMemoryKiB, p1.MemoryKiB);
        Assert.Equal(VaultFormatConstants.SaltSizeBytes, Convert.FromBase64String(p1.SaltBase64).Length);
        Assert.NotEqual(p1.SaltBase64, p2.SaltBase64);
    }

    [Fact]
    public void DeriveKey_MemoryBelowOwaspFloor_ThrowsVaultCorruptedException()
    {
        KdfParameters parameters = CreateFastTestParameters();
        parameters.MemoryKiB = 1024;

        Assert.Throws<VaultCorruptedException>(() => _kdf.DeriveKey("senha-forte-123"u8, parameters));
    }

    [Fact]
    public void DeriveKey_UnsupportedAlgorithm_ThrowsVaultCorruptedException()
    {
        KdfParameters parameters = CreateFastTestParameters();
        parameters.Algorithm = "PBKDF2";

        Assert.Throws<VaultCorruptedException>(() => _kdf.DeriveKey("senha-forte-123"u8, parameters));
    }
}
