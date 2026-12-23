using System.Text;

namespace Vault.App.UI;

/// <summary>
/// Utilitário para leitura mascarada de senhas no terminal.
/// Retorna bytes UTF-8 para reduzir a criação de strings imutáveis; o chamador deve zerar
/// o array retornado com <see cref="System.Security.Cryptography.CryptographicOperations.ZeroMemory"/>.
/// </summary>
public static class SecureConsoleReader
{
    public static byte[] ReadPasswordUtf8(string prompt)
    {
        Console.Write(prompt);

        if (Console.IsInputRedirected)
        {
            string? redirected = Console.ReadLine();
            Console.WriteLine();
            return Encoding.UTF8.GetBytes(redirected ?? string.Empty);
        }

        List<char> chars = [];
        try
        {
            while (true)
            {
                ConsoleKeyInfo key = Console.ReadKey(intercept: true);

                if (key.Key == ConsoleKey.Enter)
                {
                    Console.WriteLine();
                    break;
                }

                if (key.Key == ConsoleKey.Backspace)
                {
                    if (chars.Count > 0)
                    {
                        chars.RemoveAt(chars.Count - 1);
                        Console.Write("\b \b");
                    }

                    continue;
                }

                if (!char.IsControl(key.KeyChar))
                {
                    chars.Add(key.KeyChar);
                    Console.Write('*');
                }
            }

            char[] charArray = [.. chars];
            try
            {
                return Encoding.UTF8.GetBytes(charArray);
            }
            finally
            {
                Array.Clear(charArray);
            }
        }
        finally
        {
            chars.Clear();
        }
    }
}
