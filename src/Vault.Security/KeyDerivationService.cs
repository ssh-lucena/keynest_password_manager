using System.Security.Cryptography;
using Konscious.Security.Cryptography;
using Vault.Core.Exceptions;
using Vault.Core.Interfaces;
using Vault.Core.Models;

namespace Vault.Security;

/// <summary>
/// Derivação de chave utilizando Argon2id (biblioteca Konscious.Security.Cryptography.Argon2,
/// 100% gerenciada em C#, sem dependências nativas externas).
/// </summary>
public sealed class KeyDerivationService : IKeyDerivationService
{
    public KdfParameters CreateDefaultParameters()
    {
        byte[] salt = RandomNumberGenerator.GetBytes(VaultFormatConstants.SaltSizeBytes);
        return new KdfParameters
        {
            Algorithm = VaultFormatConstants.Argon2IdAlgorithm,
            Version = VaultFormatConstants.Argon2Version,
            MemoryKiB = VaultFormatConstants.DefaultMemoryKiB,
            Iterations = VaultFormatConstants.DefaultIterations,
            Parallelism = VaultFormatConstants.DefaultParallelism,
            SaltBase64 = Convert.ToBase64String(salt)
        };
    }

    public byte[] DeriveKey(ReadOnlySpan<byte> masterPasswordUtf8, KdfParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);

        if (masterPasswordUtf8.IsEmpty)
        {
            throw new ArgumentException("A senha mestra não pode ser vazia.", nameof(masterPasswordUtf8));
        }

        ValidateParameters(parameters, out byte[] salt);

        // Konscious exige byte[] no construtor; criamos uma cópia local que é zerada no finally.
        byte[] passwordCopy = masterPasswordUtf8.ToArray();
        try
        {
            using var argon2 = new Argon2id(passwordCopy)
            {
                Salt = salt,
                MemorySize = parameters.MemoryKiB,
                Iterations = parameters.Iterations,
                DegreeOfParallelism = parameters.Parallelism
            };

            return argon2.GetBytes(VaultFormatConstants.KeySizeBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordCopy);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    private static void ValidateParameters(KdfParameters parameters, out byte[] salt)
    {
        if (!string.Equals(parameters.Algorithm, VaultFormatConstants.Argon2IdAlgorithm, StringComparison.Ordinal))
        {
            throw new VaultCorruptedException($"Algoritmo KDF não suportado: '{parameters.Algorithm}'.");
        }

        if (parameters.Version != VaultFormatConstants.Argon2Version)
        {
            throw new VaultCorruptedException($"Versão do Argon2id não suportada: {parameters.Version}.");
        }

        if (parameters.MemoryKiB is < VaultFormatConstants.MinMemoryKiB or > VaultFormatConstants.MaxMemoryKiB)
        {
            throw new VaultCorruptedException("Parâmetro de memória do Argon2id fora dos limites permitidos.");
        }

        if (parameters.Iterations is < VaultFormatConstants.MinIterations or > VaultFormatConstants.MaxIterations)
        {
            throw new VaultCorruptedException("Parâmetro de iterações do Argon2id fora dos limites permitidos.");
        }

        if (parameters.Parallelism is < VaultFormatConstants.MinParallelism or > VaultFormatConstants.MaxParallelism)
        {
            throw new VaultCorruptedException("Parâmetro de paralelismo do Argon2id fora dos limites permitidos.");
        }

        try
        {
            salt = Convert.FromBase64String(parameters.SaltBase64);
        }
        catch (FormatException ex)
        {
            throw new VaultCorruptedException("Salt em formato Base64 inválido.", ex);
        }

        if (salt.Length != VaultFormatConstants.SaltSizeBytes)
        {
            CryptographicOperations.ZeroMemory(salt);
            throw new VaultCorruptedException($"Tamanho de salt inválido. Esperado: {VaultFormatConstants.SaltSizeBytes} bytes.");
        }
    }
}
