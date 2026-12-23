using System.Text;
using Vault.Core.Exceptions;
using Vault.Core.Models;
using Vault.Security;

namespace Vault.Tests.Security;

public sealed class EncryptionServiceTests
{
    private readonly EncryptionService _encryption = new();

    [Fact]
    public void EncryptDecrypt_ValidKeyAndAad_RoundTripsPlaintext()
    {
        byte[] key = _encryption.GenerateDataEncryptionKey();
        byte[] plaintext = Encoding.UTF8.GetBytes("dados-secretos-do-cofre");
        byte[] aad = Encoding.UTF8.GetBytes("VAULT-v1");

        EncryptedPayload encrypted = _encryption.Encrypt(key, plaintext, aad);
        byte[] decrypted = _encryption.Decrypt(key, encrypted, aad);

        Assert.Equal(plaintext, decrypted);
        Assert.NotEqual(plaintext, encrypted.Ciphertext);
    }

    [Fact]
    public void Encrypt_SameKeyAndPlaintext_GeneratesUniqueNonces()
    {
        byte[] key = _encryption.GenerateDataEncryptionKey();
        byte[] plaintext = Encoding.UTF8.GetBytes("teste");
        byte[] aad = Encoding.UTF8.GetBytes("aad");

        EncryptedPayload first = _encryption.Encrypt(key, plaintext, aad);
        EncryptedPayload second = _encryption.Encrypt(key, plaintext, aad);

        Assert.NotEqual(first.Nonce, second.Nonce);
        Assert.NotEqual(first.Ciphertext, second.Ciphertext);
    }

    [Fact]
    public void Decrypt_WrongKey_ThrowsVaultAuthenticationException()
    {
        byte[] key = _encryption.GenerateDataEncryptionKey();
        byte[] wrongKey = _encryption.GenerateDataEncryptionKey();
        byte[] aad = Encoding.UTF8.GetBytes("aad");

        EncryptedPayload encrypted = _encryption.Encrypt(key, "segredo"u8, aad);

        Assert.Throws<VaultAuthenticationException>(() => _encryption.Decrypt(wrongKey, encrypted, aad));
    }

    [Fact]
    public void Decrypt_TamperedCiphertext_ThrowsVaultAuthenticationException()
    {
        byte[] key = _encryption.GenerateDataEncryptionKey();
        byte[] aad = Encoding.UTF8.GetBytes("aad");
        EncryptedPayload encrypted = _encryption.Encrypt(key, "segredo"u8, aad);

        encrypted.Ciphertext[0] ^= 0x01;

        Assert.Throws<VaultAuthenticationException>(() => _encryption.Decrypt(key, encrypted, aad));
    }

    [Fact]
    public void Decrypt_TamperedTag_ThrowsVaultAuthenticationException()
    {
        byte[] key = _encryption.GenerateDataEncryptionKey();
        byte[] aad = Encoding.UTF8.GetBytes("aad");
        EncryptedPayload encrypted = _encryption.Encrypt(key, "segredo"u8, aad);

        encrypted.Tag[0] ^= 0x01;

        Assert.Throws<VaultAuthenticationException>(() => _encryption.Decrypt(key, encrypted, aad));
    }

    [Fact]
    public void Decrypt_TamperedAad_ThrowsVaultAuthenticationException()
    {
        byte[] key = _encryption.GenerateDataEncryptionKey();
        byte[] aad = Encoding.UTF8.GetBytes("VAULT-v1");
        byte[] tamperedAad = Encoding.UTF8.GetBytes("VAULT-v2");
        EncryptedPayload encrypted = _encryption.Encrypt(key, "segredo"u8, aad);

        Assert.Throws<VaultAuthenticationException>(() => _encryption.Decrypt(key, encrypted, tamperedAad));
    }

    [Fact]
    public void Encrypt_InvalidKeySize_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => _encryption.Encrypt(new byte[16], "segredo"u8, []));
    }
}
