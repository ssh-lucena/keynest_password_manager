using System.Security.Cryptography;
using Vault.Core.Interfaces;

namespace Vault.Security;

/// <summary>
/// Gerador de senhas criptograficamente seguro utilizando <see cref="RandomNumberGenerator"/>.
/// Garante ausência de viés de módulo e pelo menos um caractere de cada conjunto habilitado.
/// </summary>
public sealed class PasswordGenerator : IPasswordGenerator
{
    public const int MinLength = 8;
    public const int MaxLength = 256;

    private const string Uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Lowercase = "abcdefghijklmnopqrstuvwxyz";
    private const string Digits = "0123456789";
    private const string Symbols = "!@#$%^&*()-_=+[]{}:;,.?/";

    public string Generate(
        int length = 20,
        bool includeUppercase = true,
        bool includeLowercase = true,
        bool includeDigits = true,
        bool includeSymbols = true)
    {
        if (length is < MinLength or > MaxLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(length),
                $"O comprimento da senha deve estar entre {MinLength} e {MaxLength} caracteres.");
        }

        List<string> enabledSets = [];
        if (includeUppercase) enabledSets.Add(Uppercase);
        if (includeLowercase) enabledSets.Add(Lowercase);
        if (includeDigits) enabledSets.Add(Digits);
        if (includeSymbols) enabledSets.Add(Symbols);

        if (enabledSets.Count == 0)
        {
            throw new ArgumentException("Selecione pelo menos um conjunto de caracteres.");
        }

        if (length < enabledSets.Count)
        {
            throw new ArgumentException(
                $"O comprimento mínimo para os conjuntos selecionados é {enabledSets.Count}.",
                nameof(length));
        }

        string pool = string.Concat(enabledSets);
        char[] password = new char[length];

        try
        {
            int index = 0;

            // Garante ao menos um caractere de cada categoria selecionada.
            foreach (string set in enabledSets)
            {
                password[index++] = set[RandomNumberGenerator.GetInt32(set.Length)];
            }

            // Preenche o restante sorteando uniformemente do conjunto completo.
            for (; index < length; index++)
            {
                password[index] = pool[RandomNumberGenerator.GetInt32(pool.Length)];
            }

            // Embaralha com Fisher-Yates usando CSPRNG para remover previsibilidade de posição.
            for (int i = length - 1; i > 0; i--)
            {
                int j = RandomNumberGenerator.GetInt32(i + 1);
                (password[i], password[j]) = (password[j], password[i]);
            }

            return new string(password);
        }
        finally
        {
            Array.Clear(password);
        }
    }
}
