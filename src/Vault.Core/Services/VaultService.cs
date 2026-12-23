using System.Security.Cryptography;
using System.Text.Json;
using Vault.Core.Exceptions;
using Vault.Core.Interfaces;
using Vault.Core.Models;

namespace Vault.Core.Services;

/// <summary>
/// Serviço de domínio responsável pelo ciclo de vida inicial do cofre (criação e desbloqueio)
/// usando Envelope Encryption (KEK derivada via Argon2id protegendo uma DEK aleatória de 256 bits).
/// As operações de gerenciamento de credenciais serão adicionadas na próxima etapa.
/// </summary>
public sealed class VaultService
{
    private static readonly JsonSerializerOptions PayloadJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        MaxDepth = 16
    };

    private readonly IKeyDerivationService _kdf;
    private readonly IEncryptionService _encryption;
    private readonly IVaultStorage _storage;

    public VaultService(
        IKeyDerivationService kdf,
        IEncryptionService encryption,
        IVaultStorage storage)
    {
        _kdf = kdf ?? throw new ArgumentNullException(nameof(kdf));
        _encryption = encryption ?? throw new ArgumentNullException(nameof(encryption));
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
    }

    public string VaultFilePath => _storage.VaultFilePath;

    public bool VaultExists() => _storage.Exists();

    /// <summary>
    /// Cria um novo cofre vazio protegido pela senha mestra informada.
    /// O chamador é responsável por zerar <paramref name="masterPasswordUtf8"/> após a chamada.
    /// </summary>
    public async Task CreateVaultAsync(
        ReadOnlyMemory<byte> masterPasswordUtf8,
        CancellationToken cancellationToken = default)
    {
        if (masterPasswordUtf8.IsEmpty)
        {
            throw new ArgumentException("A senha mestra não pode ser vazia.", nameof(masterPasswordUtf8));
        }

        if (_storage.Exists())
        {
            throw new VaultAlreadyExistsException();
        }

        VaultEnvelope envelope = BuildNewEnvelope(masterPasswordUtf8.Span);
        await _storage.SaveAsync(envelope, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Carrega, autentica e descriptografa o cofre usando a senha mestra informada.
    /// Rejeita integralmente o conteúdo em caso de falha na autenticação ou corrupção.
    /// O chamador é responsável por zerar <paramref name="masterPasswordUtf8"/> após a chamada.
    /// </summary>
    public async Task<VaultSession> UnlockVaultAsync(
        ReadOnlyMemory<byte> masterPasswordUtf8,
        CancellationToken cancellationToken = default)
    {
        if (masterPasswordUtf8.IsEmpty)
        {
            throw new VaultAuthenticationException();
        }

        VaultEnvelope envelope = await _storage.LoadAsync(cancellationToken).ConfigureAwait(false);
        return UnlockFromEnvelope(masterPasswordUtf8.Span, envelope);
    }

    private VaultEnvelope BuildNewEnvelope(ReadOnlySpan<byte> masterPasswordUtf8)
    {
        KdfParameters kdfParams = _kdf.CreateDefaultParameters();
        var envelope = new VaultEnvelope
        {
            Format = VaultFormatConstants.MagicHeader,
            SchemaVersion = VaultFormatConstants.CurrentSchemaVersion,
            Kdf = kdfParams
        };

        byte[] aad = envelope.BuildCanonicalAad();
        byte[]? kek = null;
        byte[]? dek = null;
        byte[]? plaintextPayload = null;

        try
        {
            kek = _kdf.DeriveKey(masterPasswordUtf8, kdfParams);
            dek = _encryption.GenerateDataEncryptionKey();

            // 1. Protege a DEK com a KEK usando um nonce único e o cabeçalho canônico como AAD.
            EncryptedPayload wrappedDek = _encryption.Encrypt(kek, dek, aad);
            envelope.KeyWrap = EncryptedBlock.FromPayload(wrappedDek);

            // 2. Criptografa o payload inicial com a DEK usando OUTRO nonce único e o mesmo AAD.
            var initialData = new VaultData();
            plaintextPayload = JsonSerializer.SerializeToUtf8Bytes(initialData, PayloadJsonOptions);
            EncryptedPayload encryptedPayload = _encryption.Encrypt(dek, plaintextPayload, aad);
            envelope.Payload = EncryptedBlock.FromPayload(encryptedPayload);

            return envelope;
        }
        finally
        {
            if (kek is not null) CryptographicOperations.ZeroMemory(kek);
            if (dek is not null) CryptographicOperations.ZeroMemory(dek);
            if (plaintextPayload is not null) CryptographicOperations.ZeroMemory(plaintextPayload);
        }
    }

    private VaultSession UnlockFromEnvelope(ReadOnlySpan<byte> masterPasswordUtf8, VaultEnvelope envelope)
    {
        byte[] aad = envelope.BuildCanonicalAad();
        byte[]? kek = null;
        byte[]? dek = null;
        byte[]? plaintextPayload = null;
        bool sessionCreated = false;

        try
        {
            kek = _kdf.DeriveKey(masterPasswordUtf8, envelope.Kdf);
            dek = _encryption.Decrypt(kek, envelope.KeyWrap.ToPayload(), aad);

            if (dek.Length != VaultFormatConstants.KeySizeBytes)
            {
                throw new VaultCorruptedException("A chave interna do cofre possui tamanho inválido.");
            }

            plaintextPayload = _encryption.Decrypt(dek, envelope.Payload.ToPayload(), aad);

            VaultData? data = JsonSerializer.Deserialize<VaultData>(plaintextPayload, PayloadJsonOptions);
            if (data is null || data.SchemaVersion != VaultFormatConstants.CurrentSchemaVersion)
            {
                throw new VaultCorruptedException("O conteúdo descriptografado do cofre está em formato inválido ou incompatível.");
            }

            var session = new VaultSession(dek, envelope, data);
            sessionCreated = true;
            return session;
        }
        catch (JsonException ex)
        {
            throw new VaultCorruptedException("O payload interno do cofre não é um JSON válido.", ex);
        }
        catch (FormatException ex)
        {
            throw new VaultCorruptedException("Os campos codificados do cofre estão corrompidos.", ex);
        }
        finally
        {
            if (kek is not null) CryptographicOperations.ZeroMemory(kek);
            if (plaintextPayload is not null) CryptographicOperations.ZeroMemory(plaintextPayload);

            // Se a sessão não foi criada (ex.: erro após unwrap da DEK), zeramos a DEK imediatamente.
            if (!sessionCreated && dek is not null)
            {
                CryptographicOperations.ZeroMemory(dek);
            }
        }
    }
}
