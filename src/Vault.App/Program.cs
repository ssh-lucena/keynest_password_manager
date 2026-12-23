using System.Text;
using Vault.App.UI;
using Vault.Core.Services;
using Vault.Security;
using Vault.Storage;

Console.OutputEncoding = Encoding.UTF8;

string vaultPath = Path.Combine(Directory.GetCurrentDirectory(), "data", "vault.dat");

var kdfService = new KeyDerivationService();
var encryptionService = new EncryptionService();
var passwordGenerator = new PasswordGenerator();
var storage = new VaultStorage(vaultPath);
var vaultService = new VaultService(kdfService, encryptionService, storage);

var menu = new ConsoleMenu(vaultService, passwordGenerator);
await menu.RunAsync();
