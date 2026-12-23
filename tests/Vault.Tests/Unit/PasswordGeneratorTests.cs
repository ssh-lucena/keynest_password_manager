using Vault.Security;

namespace Vault.Tests.Unit;

public sealed class PasswordGeneratorTests
{
    private readonly PasswordGenerator _generator = new();

    [Fact]
    public void Generate_DefaultOptions_Returns20CharsWithAllClasses()
    {
        string password = _generator.Generate();

        Assert.Equal(20, password.Length);
        Assert.Contains(password, char.IsUpper);
        Assert.Contains(password, char.IsLower);
        Assert.Contains(password, char.IsDigit);
        Assert.Contains(password, c => !char.IsLetterOrDigit(c));
    }

    [Fact]
    public void Generate_MultipleCalls_ProduceUniquePasswords()
    {
        HashSet<string> passwords = [];
        for (int i = 0; i < 50; i++)
        {
            passwords.Add(_generator.Generate(24));
        }

        Assert.Equal(50, passwords.Count);
    }

    [Theory]
    [InlineData(7)]
    [InlineData(0)]
    [InlineData(257)]
    public void Generate_InvalidLength_ThrowsArgumentOutOfRangeException(int length)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => _generator.Generate(length));
    }

    [Fact]
    public void Generate_NoCharacterSetsEnabled_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() =>
            _generator.Generate(16, includeUppercase: false, includeLowercase: false, includeDigits: false, includeSymbols: false));
    }
}
