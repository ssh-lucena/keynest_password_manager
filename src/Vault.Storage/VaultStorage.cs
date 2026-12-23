using System.Security.Cryptography;
using System.Text.Json;
using Vault.Core.Exceptions;
using Vault.Core.Interfaces;
using Vault.Core.Models;

namespace Vault.Storage;

/// <summary>
/// Persistência local segura do envelope JSON em <c>vault.dat</c>.
/// Utiliza escrita atômica (arquivo temporário no mesmo diretório, fsync, validação pós-gravação
/// e substituição atômica) para nunca corromper um cofre existente em caso de falha.
/// </summary>
public sealed class VaultStorage : IVaultStorage
{
    private const long MaxEnvelopeFileSizeBytes = 50L * 1024 * 1024; // 50 MiB

    private static readonly JsonSerializerOptions EnvelopeJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        MaxDepth = 8
    };

    public string VaultFilePath { get; }

    public VaultStorage(string vaultFilePath)
    {
        if (string.IsNullOrWhiteSpace(vaultFilePath))
        {
            throw new ArgumentException("O caminho do arquivo do cofre não pode ser vazio.", nameof(vaultFilePath));
        }

        VaultFilePath = Path.GetFullPath(vaultFilePath);
    }

    public bool Exists() => File.Exists(VaultFilePath);

    public async Task SaveAsync(VaultEnvelope envelope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ValidateEnvelope(envelope);

        string? directory = Path.GetDirectoryName(VaultFilePath);
        if (string.IsNullOrWhiteSpace(directory))
        {
            throw new VaultException("Não foi possível determinar o diretório do arquivo do cofre.");
        }

        Directory.CreateDirectory(directory);

        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(envelope, EnvelopeJsonOptions);
        string tempFilePath = Path.Combine(
            directory,
            $"{Path.GetFileName(VaultFilePath)}.{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}.tmp");

        try
        {
            var streamOptions = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.Asynchronous | FileOptions.WriteThrough
            };

            if (!OperatingSystem.IsWindows())
            {
                streamOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            await using (var stream = new FileStream(tempFilePath, streamOptions))
            {
                await stream.WriteAsync(jsonBytes, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            // Re-lê e valida o arquivo temporário antes de substituir o cofre original.
            await ReadAndValidateFileAsync(tempFilePath, cancellationToken).ConfigureAwait(false);

            File.Move(tempFilePath, VaultFilePath, overwrite: true);
        }
        catch
        {
            TryDeleteTempFile(tempFilePath);
            throw;
        }
    }

    public async Task<VaultEnvelope> LoadAsync(CancellationToken cancellationToken = default)
    {
        if (!Exists())
        {
            throw new FileNotFoundException("O arquivo do cofre não foi encontrado.", VaultFilePath);
        }

        return await ReadAndValidateFileAsync(VaultFilePath, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<VaultEnvelope> ReadAndValidateFileAsync(
        string path,
        CancellationToken cancellationToken)
    {
        var fileInfo = new FileInfo(path);
        if (fileInfo.Length == 0)
        {
            throw new VaultCorruptedException("O arquivo do cofre está vazio.");
        }

        if (fileInfo.Length > MaxEnvelopeFileSizeBytes)
        {
            throw new VaultCorruptedException("O arquivo do cofre excede o tamanho máximo permitido.");
        }

        byte[] content = await File.ReadAllBytesAsync(path, cancellationToken).ConfigureAwait(false);

        VaultEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<VaultEnvelope>(content, EnvelopeJsonOptions);
        }
        catch (JsonException ex)
        {
            throw new VaultCorruptedException("O arquivo do cofre não contém um envelope JSON válido.", ex);
        }

        if (envelope is null)
        {
            throw new VaultCorruptedException("O envelope do cofre está nulo ou malformado.");
        }

        ValidateEnvelope(envelope);
        return envelope;
    }

    private static void ValidateEnvelope(VaultEnvelope envelope)
    {
        if (!string.Equals(envelope.Format, VaultFormatConstants.MagicHeader, StringComparison.Ordinal))
        {
            throw new VaultCorruptedException("Cabeçalho de formato do cofre inválido.");
        }

        if (envelope.SchemaVersion != VaultFormatConstants.CurrentSchemaVersion)
        {
            throw new VaultCorruptedException($"Versão de esquema do cofre não suportada: {envelope.SchemaVersion}.");
        }

        if (envelope.Kdf is null)
        {
            throw new VaultCorruptedException("Parâmetros KDF ausentes no envelope.");
        }

        if (!string.Equals(envelope.Kdf.Algorithm, VaultFormatConstants.Argon2IdAlgorithm, StringComparison.Ordinal) ||
            envelope.Kdf.Version != VaultFormatConstants.Argon2Version)
        {
            throw new VaultCorruptedException("Algoritmo ou versão de KDF não suportados.");
        }

        if (envelope.Kdf.MemoryKiB is < VaultFormatConstants.MinMemoryKiB or > VaultFormatConstants.MaxMemoryKiB ||
            envelope.Kdf.Iterations is < VaultFormatConstants.MinIterations or > VaultFormatConstants.MaxIterations ||
            envelope.Kdf.Parallelism is < VaultFormatConstants.MinParallelism or > VaultFormatConstants.MaxParallelism)
        {
            throw new VaultCorruptedException("Parâmetros de custo do Argon2id fora dos limites permitidos.");
        }

        ValidateBase64Length(envelope.Kdf.SaltBase64, VaultFormatConstants.SaltSizeBytes, "salt");

        ValidateEncryptedBlock(envelope.KeyWrap, "keyWrap", expectedCiphertextLength: VaultFormatConstants.KeySizeBytes);
        ValidateEncryptedBlock(envelope.Payload, "payload", expectedCiphertextLength: null);
    }

    private static void ValidateEncryptedBlock(EncryptedBlock? block, string fieldName, int? expectedCiphertextLength)
    {
        if (block is null)
        {
            throw new VaultCorruptedException($"Bloco '{fieldName}' ausente no envelope.");
        }

        if (!string.Equals(block.Algorithm, VaultFormatConstants.Aes256GcmAlgorithm, StringComparison.Ordinal))
        {
            throw new VaultCorruptedException($"Algoritmo não suportado no bloco '{fieldName}': '{block.Algorithm}'.");
        }

        ValidateBase64Length(block.NonceBase64, VaultFormatConstants.NonceSizeBytes, $"{fieldName}.nonce");
        ValidateBase64Length(block.TagBase64, VaultFormatConstants.TagSizeBytes, $"{fieldName}.tag");

        byte[] ciphertext;
        try
        {
            ciphertext = Convert.FromBase64String(block.CiphertextBase64 ?? string.Empty);
        }
        catch (FormatException ex)
        {
            throw new VaultCorruptedException($"Campo '{fieldName}.ciphertext' não é um Base64 válido.", ex);
        }

        if (ciphertext.Length == 0 || (expectedCiphertextLength.HasValue && ciphertext.Length != expectedCiphertextLength.Value))
        {
            throw new VaultCorruptedException($"Tamanho inválido para '{fieldName}.ciphertext'.");
        }
    }

    private static void ValidateBase64Length(string? base64, int expectedLength, string fieldName)
    {
        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(base64 ?? string.Empty);
        }
        catch (FormatException ex)
        {
            throw new VaultCorruptedException($"Campo '{fieldName}' não é um Base64 válido.", ex);
        }

        if (bytes.Length != expectedLength)
        {
            throw new VaultCorruptedException($"Tamanho inválido para '{fieldName}'. Esperado: {expectedLength} bytes.");
        }
    }

    private static void TryDeleteTempFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Mantém a exceção original caso a limpeza do temporário falhe.
        }
    }
}
