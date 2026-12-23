using System.Security.Cryptography;
using Vault.Core.Exceptions;
using Vault.Core.Interfaces;
using Vault.Core.Models;

namespace Vault.Security;

/// <summary>
/// Serviço de criptografia autenticada utilizando AES-256-GCM da BCL oficial do .NET.
/// Gera um nonce único de 96 bits via CSPRNG para cada operação e aplica falha fechada (fail-closed)
/// em qualquer erro de autenticação.
/// </summary>
public sealed class EncryptionService : IEncryptionService
{
    public byte[] GenerateDataEncryptionKey() =>
        RandomNumberGenerator.GetBytes(VaultFormatConstants.KeySizeBytes);

    public EncryptedPayload Encrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData)
    {
        if (key.Length != VaultFormatConstants.KeySizeBytes)
        {
            throw new ArgumentException($"A chave AES-256 deve ter exatamente {VaultFormatConstants.KeySizeBytes} bytes.", nameof(key));
        }

        byte[] nonce = RandomNumberGenerator.GetBytes(VaultFormatConstants.NonceSizeBytes);
        byte[] tag = new byte[VaultFormatConstants.TagSizeBytes];
        byte[] ciphertext = new byte[plaintext.Length];

        using var aesGcm = new AesGcm(key, VaultFormatConstants.TagSizeBytes);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

        return new EncryptedPayload(nonce, tag, ciphertext);
    }

    public byte[] Decrypt(
        ReadOnlySpan<byte> key,
        EncryptedPayload encrypted,
        ReadOnlySpan<byte> associatedData)
    {
        ArgumentNullException.ThrowIfNull(encrypted);

        if (key.Length != VaultFormatConstants.KeySizeBytes)
        {
            throw new ArgumentException($"A chave AES-256 deve ter exatamente {VaultFormatConstants.KeySizeBytes} bytes.", nameof(key));
        }

        if (encrypted.Nonce is null || encrypted.Nonce.Length != VaultFormatConstants.NonceSizeBytes)
        {
            throw new VaultCorruptedException($"Tamanho de nonce inválido. Esperado: {VaultFormatConstants.NonceSizeBytes} bytes.");
        }

        if (encrypted.Tag is null || encrypted.Tag.Length != VaultFormatConstants.TagSizeBytes)
        {
            throw new VaultCorruptedException($"Tamanho de tag de autenticação inválido. Esperado: {VaultFormatConstants.TagSizeBytes} bytes.");
        }

        if (encrypted.Ciphertext is null)
        {
            throw new VaultCorruptedException("Ciphertext ausente no envelope.");
        }

        byte[] plaintext = new byte[encrypted.Ciphertext.Length];
        try
        {
            using var aesGcm = new AesGcm(key, VaultFormatConstants.TagSizeBytes);
            aesGcm.Decrypt(encrypted.Nonce, encrypted.Ciphertext, encrypted.Tag, plaintext, associatedData);
            return plaintext;
        }
        catch (CryptographicException ex)
        {
            // Falha fechada: garante que nenhum dado parcial permaneça no buffer em caso de erro de autenticação.
            CryptographicOperations.ZeroMemory(plaintext);
            throw new VaultAuthenticationException(ex);
        }
    }
}
