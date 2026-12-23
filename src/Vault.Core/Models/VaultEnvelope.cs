using System.Buffers.Binary;
using System.Text;

namespace Vault.Core.Models;

/// <summary>
/// Constantes de formato e parâmetros criptográficos versionados do cofre.
/// </summary>
public static class VaultFormatConstants
{
    public const string MagicHeader = "VAULT";
    public const int CurrentSchemaVersion = 1;

    public const string Argon2IdAlgorithm = "Argon2id";
    public const int Argon2Version = 19; // v=1.3 conforme RFC 9106 (0x13 = 19)

    public const string Aes256GcmAlgorithm = "AES-256-GCM";

    public const int SaltSizeBytes = 16;   // 128 bits
    public const int KeySizeBytes = 32;    // 256 bits (KEK e DEK)
    public const int NonceSizeBytes = 12;  // 96 bits (tamanho recomendado pelo NIST para GCM)
    public const int TagSizeBytes = 16;    // 128 bits

    // Baseline inicial para cofre local desktop (acima do piso mínimo OWASP de 19 MiB / t=2 / p=1).
    // Os valores efetivos são gravados no envelope para permitir migrações e calibração futura.
    public const int DefaultMemoryKiB = 65_536; // 64 MiB
    public const int DefaultIterations = 3;
    public const int DefaultParallelism = 4;

    // Limites defensivos ao ler envelopes de disco para evitar DoS por alocação excessiva.
    public const int MinMemoryKiB = 19_456;       // Piso OWASP (19 MiB)
    public const int MaxMemoryKiB = 2_097_152;    // 2 GiB
    public const int MinIterations = 1;
    public const int MaxIterations = 32;
    public const int MinParallelism = 1;
    public const int MaxParallelism = 64;
}

/// <summary>
/// Envelope público persistido em <c>vault.dat</c>.
/// Nunca contém a senha mestra, KEK, DEK em texto claro ou dados sensíveis do cofre.
/// </summary>
public sealed class VaultEnvelope
{
    public string Format { get; set; } = VaultFormatConstants.MagicHeader;
    public int SchemaVersion { get; set; } = VaultFormatConstants.CurrentSchemaVersion;
    public KdfParameters Kdf { get; set; } = new();
    public EncryptedBlock KeyWrap { get; set; } = new();
    public EncryptedBlock Payload { get; set; } = new();

    /// <summary>
    /// Constrói os Dados Associados Autenticados (AAD) de forma canônica e sem ambiguidade
    /// usando prefixos de tamanho em big-endian. Qualquer alteração nos metadados do envelope
    /// invalida a tag de autenticação do AES-256-GCM.
    /// </summary>
    public byte[] BuildCanonicalAad()
    {
        ArgumentNullException.ThrowIfNull(Kdf);

        byte[] formatBytes = Encoding.UTF8.GetBytes(Format ?? string.Empty);
        byte[] kdfAlgBytes = Encoding.UTF8.GetBytes(Kdf.Algorithm ?? string.Empty);
        byte[] saltBytes = Convert.FromBase64String(Kdf.SaltBase64 ?? string.Empty);

        int totalSize =
            4 + formatBytes.Length +
            4 + // SchemaVersion
            4 + kdfAlgBytes.Length +
            4 + // Kdf.Version
            4 + // Kdf.MemoryKiB
            4 + // Kdf.Iterations
            4 + // Kdf.Parallelism
            4 + saltBytes.Length;

        byte[] aad = new byte[totalSize];
        Span<byte> span = aad;
        int offset = 0;

        WriteLengthPrefixed(span, ref offset, formatBytes);
        WriteInt32(span, ref offset, SchemaVersion);
        WriteLengthPrefixed(span, ref offset, kdfAlgBytes);
        WriteInt32(span, ref offset, Kdf.Version);
        WriteInt32(span, ref offset, Kdf.MemoryKiB);
        WriteInt32(span, ref offset, Kdf.Iterations);
        WriteInt32(span, ref offset, Kdf.Parallelism);
        WriteLengthPrefixed(span, ref offset, saltBytes);

        return aad;
    }

    private static void WriteInt32(Span<byte> destination, ref int offset, int value)
    {
        BinaryPrimitives.WriteInt32BigEndian(destination.Slice(offset, 4), value);
        offset += 4;
    }

    private static void WriteLengthPrefixed(Span<byte> destination, ref int offset, ReadOnlySpan<byte> value)
    {
        WriteInt32(destination, ref offset, value.Length);
        value.CopyTo(destination.Slice(offset, value.Length));
        offset += value.Length;
    }
}

/// <summary>
/// Parâmetros versionados da função de derivação de chave (Argon2id).
/// </summary>
public sealed class KdfParameters
{
    public string Algorithm { get; set; } = VaultFormatConstants.Argon2IdAlgorithm;
    public int Version { get; set; } = VaultFormatConstants.Argon2Version;
    public int MemoryKiB { get; set; } = VaultFormatConstants.DefaultMemoryKiB;
    public int Iterations { get; set; } = VaultFormatConstants.DefaultIterations;
    public int Parallelism { get; set; } = VaultFormatConstants.DefaultParallelism;
    public string SaltBase64 { get; set; } = string.Empty;
}

/// <summary>
/// Bloco criptografado serializado no envelope JSON.
/// </summary>
public sealed class EncryptedBlock
{
    public string Algorithm { get; set; } = VaultFormatConstants.Aes256GcmAlgorithm;
    public string NonceBase64 { get; set; } = string.Empty;
    public string TagBase64 { get; set; } = string.Empty;
    public string CiphertextBase64 { get; set; } = string.Empty;

    public EncryptedPayload ToPayload() => new(
        Convert.FromBase64String(NonceBase64),
        Convert.FromBase64String(TagBase64),
        Convert.FromBase64String(CiphertextBase64));

    public static EncryptedBlock FromPayload(EncryptedPayload payload, string algorithm = VaultFormatConstants.Aes256GcmAlgorithm) => new()
    {
        Algorithm = algorithm,
        NonceBase64 = Convert.ToBase64String(payload.Nonce),
        TagBase64 = Convert.ToBase64String(payload.Tag),
        CiphertextBase64 = Convert.ToBase64String(payload.Ciphertext)
    };
}

/// <summary>
/// Representação binária em memória de um dado criptografado com AES-256-GCM.
/// </summary>
public sealed record EncryptedPayload(byte[] Nonce, byte[] Tag, byte[] Ciphertext);
