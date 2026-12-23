using Vault.Core.Models;

namespace Vault.Core.Interfaces;

/// <summary>
/// Deriva uma chave de criptografia de chave (KEK) de 256 bits a partir da senha mestra.
/// </summary>
public interface IKeyDerivationService
{
    KdfParameters CreateDefaultParameters();
    byte[] DeriveKey(ReadOnlySpan<byte> masterPasswordUtf8, KdfParameters parameters);
}

/// <summary>
/// Fornece criptografia autenticada (AES-256-GCM) e geração segura de DEK.
/// </summary>
public interface IEncryptionService
{
    byte[] GenerateDataEncryptionKey();
    EncryptedPayload Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData);
    byte[] Decrypt(ReadOnlySpan<byte> key, EncryptedPayload encrypted, ReadOnlySpan<byte> associatedData);
}

/// <summary>
/// Gera senhas aleatórias utilizando um gerador criptograficamente seguro (CSPRNG).
/// </summary>
public interface IPasswordGenerator
{
    string Generate(
        int length = 20,
        bool includeUppercase = true,
        bool includeLowercase = true,
        bool includeDigits = true,
        bool includeSymbols = true);
}
