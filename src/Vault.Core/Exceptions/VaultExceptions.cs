namespace Vault.Core.Exceptions;

/// <summary>
/// Exceção base para erros de domínio do Vault.
/// </summary>
public class VaultException : Exception
{
    public VaultException(string message) : base(message)
    {
    }

    public VaultException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>
/// Lançada quando a autenticação criptográfica falha (senha incorreta ou dados/metadados adulterados).
/// A mensagem é intencionalmente genérica para não revelar a causa exata.
/// </summary>
public sealed class VaultAuthenticationException : VaultException
{
    private const string DefaultMessage =
        "Não foi possível desbloquear o cofre. Senha incorreta ou arquivo adulterado.";

    public VaultAuthenticationException(string message = DefaultMessage)
        : base(message)
    {
    }

    public VaultAuthenticationException(Exception innerException)
        : base(DefaultMessage, innerException)
    {
    }

    public VaultAuthenticationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Lançada quando o arquivo do cofre está corrompido, malformado ou usa uma versão não suportada.
/// </summary>
public sealed class VaultCorruptedException : VaultException
{
    public VaultCorruptedException(string message) : base(message)
    {
    }

    public VaultCorruptedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Lançada ao tentar criar um cofre em um caminho que já possui um arquivo existente.
/// </summary>
public sealed class VaultAlreadyExistsException : VaultException
{
    public VaultAlreadyExistsException(string message = "Já existe um cofre criado neste local.")
        : base(message)
    {
    }
}
