using System.Security.Cryptography;
using Vault.Core.Exceptions;
using Vault.Core.Interfaces;
using Vault.Core.Services;

namespace Vault.App.UI;

/// <summary>
/// Interface textual principal da fundação do Vault.
/// </summary>
public sealed class ConsoleMenu
{
    private const int MinMasterPasswordLength = 12;

    private readonly VaultService _vaultService;
    private readonly IPasswordGenerator _passwordGenerator;
    private VaultSession? _session;

    public ConsoleMenu(VaultService vaultService, IPasswordGenerator passwordGenerator)
    {
        _vaultService = vaultService ?? throw new ArgumentNullException(nameof(vaultService));
        _passwordGenerator = passwordGenerator ?? throw new ArgumentNullException(nameof(passwordGenerator));
    }

    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            bool running = true;
            while (running)
            {
                RenderHeader();

                if (_session is { IsUnlocked: true })
                {
                    running = HandleUnlockedMenu();
                }
                else
                {
                    running = await HandleLockedMenuAsync(cancellationToken).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            LockCurrentSession();
        }
    }

    private void RenderHeader()
    {
        Console.WriteLine();
        Console.WriteLine("==========================================");
        Console.WriteLine("  VAULT — Password Manager (Fundação v1)  ");
        Console.WriteLine("==========================================");
        string status = _session is { IsUnlocked: true }
            ? "DESBLOQUEADO"
            : _vaultService.VaultExists() ? "BLOQUEADO" : "NÃO CRIADO";

        Console.WriteLine($"  Estado : {status}");
        Console.WriteLine($"  Cofre  : {_vaultService.VaultFilePath}");
        Console.WriteLine("------------------------------------------");
    }

    private async Task<bool> HandleLockedMenuAsync(CancellationToken cancellationToken)
    {
        bool exists = _vaultService.VaultExists();

        if (!exists)
        {
            Console.WriteLine("  1. Criar novo cofre");
        }
        else
        {
            Console.WriteLine("  1. Desbloquear cofre");
        }

        Console.WriteLine("  2. Gerar senha segura");
        Console.WriteLine("  0. Sair");
        Console.Write("Escolha uma opção: ");

        string? choice = Console.ReadLine()?.Trim();
        switch (choice)
        {
            case "1" when !exists:
                await CreateVaultFlowAsync(cancellationToken).ConfigureAwait(false);
                return true;
            case "1" when exists:
                await UnlockVaultFlowAsync(cancellationToken).ConfigureAwait(false);
                return true;
            case "2":
                GeneratePasswordFlow();
                return true;
            case "0":
                Console.WriteLine("Encerrando Vault.");
                return false;
            default:
                Console.WriteLine("Opção inválida.");
                return true;
        }
    }

    private bool HandleUnlockedMenu()
    {
        VaultSession session = _session!;
        Console.WriteLine($"  Credenciais : {session.CredentialCount}");
        Console.WriteLine($"  Criado em   : {session.CreatedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}");
        Console.WriteLine($"  Criptografia: {session.Envelope.Kdf.Algorithm} + {session.Envelope.Payload.Algorithm}");
        Console.WriteLine("------------------------------------------");
        Console.WriteLine("  [Nota] Operações de credenciais serão adicionadas na próxima etapa.");
        Console.WriteLine("  1. Gerar senha segura");
        Console.WriteLine("  2. Bloquear cofre");
        Console.WriteLine("  0. Sair");
        Console.Write("Escolha uma opção: ");

        string? choice = Console.ReadLine()?.Trim();
        switch (choice)
        {
            case "1":
                GeneratePasswordFlow();
                return true;
            case "2":
                LockCurrentSession();
                Console.WriteLine("Cofre bloqueado com segurança.");
                return true;
            case "0":
                LockCurrentSession();
                Console.WriteLine("Cofre bloqueado. Encerrando Vault.");
                return false;
            default:
                Console.WriteLine("Opção inválida.");
                return true;
        }
    }

    private async Task CreateVaultFlowAsync(CancellationToken cancellationToken)
    {
        Console.WriteLine();
        Console.WriteLine($"Defina uma senha mestra forte (mínimo {MinMasterPasswordLength} caracteres).");
        Console.WriteLine("ATENÇÃO: a senha mestra nunca é salva e não pode ser recuperada.");

        byte[] password = SecureConsoleReader.ReadPasswordUtf8("Senha mestra: ");
        byte[] confirmation = [];

        try
        {
            if (password.Length < MinMasterPasswordLength)
            {
                Console.WriteLine($"A senha mestra deve ter pelo menos {MinMasterPasswordLength} bytes/caracteres.");
                return;
            }

            confirmation = SecureConsoleReader.ReadPasswordUtf8("Confirme a senha mestra: ");
            if (!CryptographicOperations.FixedTimeEquals(password, confirmation))
            {
                Console.WriteLine("As senhas não coincidem. Operação cancelada.");
                return;
            }

            Console.WriteLine("Derivando chave (Argon2id) e inicializando cofre criptografado...");
            await _vaultService.CreateVaultAsync(password, cancellationToken).ConfigureAwait(false);
            Console.WriteLine("Cofre criado com sucesso!");
        }
        catch (VaultAlreadyExistsException ex)
        {
            Console.WriteLine($"Erro: {ex.Message}");
        }
        catch (VaultException ex)
        {
            Console.WriteLine($"Erro ao criar o cofre: {ex.Message}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            if (confirmation.Length > 0)
            {
                CryptographicOperations.ZeroMemory(confirmation);
            }
        }
    }

    private async Task UnlockVaultFlowAsync(CancellationToken cancellationToken)
    {
        Console.WriteLine();
        byte[] password = SecureConsoleReader.ReadPasswordUtf8("Senha mestra: ");
        try
        {
            Console.WriteLine("Derivando chave (Argon2id) e autenticando cofre...");
            _session = await _vaultService.UnlockVaultAsync(password, cancellationToken).ConfigureAwait(false);
            Console.WriteLine("Cofre desbloqueado com sucesso.");
        }
        catch (VaultAuthenticationException ex)
        {
            Console.WriteLine($"Acesso negado: {ex.Message}");
        }
        catch (VaultCorruptedException ex)
        {
            Console.WriteLine($"Arquivo inválido ou corrompido: {ex.Message}");
        }
        catch (FileNotFoundException)
        {
            Console.WriteLine("Arquivo do cofre não encontrado.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
        }
    }

    private void GeneratePasswordFlow()
    {
        Console.WriteLine();
        string generated = _passwordGenerator.Generate();
        Console.WriteLine($"Senha gerada (20 caracteres): {generated}");
    }

    private void LockCurrentSession()
    {
        _session?.Lock();
        _session = null;
    }
}
