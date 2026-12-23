# Vault — Password Manager (C# / .NET 10)

Gerenciador de senhas local, offline e multiplataforma desenvolvido com foco em segurança desde a arquitetura inicial, simplicidade e aprendizado prático de Segurança da Informação.

> **Status atual:** Fundação inicial (Etapas 1–5 concluídas) — criação e desbloqueio do cofre com *Envelope Encryption*, persistência atômica versionada, gerador CSPRNG e suíte de testes unitários e de segurança. O CRUD de credenciais será implementado nas próximas etapas do MVP.

## Arquitetura

- **`src/Vault.Core`**: modelos (`Credential`, `VaultData`, `VaultEnvelope`), contratos, exceções de domínio (`VaultAuthenticationException`, `VaultCorruptedException`, `VaultAlreadyExistsException`) e serviços (`VaultService`, `VaultSession`). Zero dependências externas.
- **`src/Vault.Security`**: `KeyDerivationService` (Argon2id via `Konscious.Security.Cryptography.Argon2`), `EncryptionService` (AES-256-GCM via BCL do .NET) e `PasswordGenerator` (CSPRNG com *Fisher-Yates*).
- **`src/Vault.Storage`**: leitura e gravação atômica de `data/vault.dat` (arquivo temporário no mesmo diretório, `Flush(flushToDisk: true)`, re-leitura de validação e `File.Move` com `overwrite: true`).
- **`src/Vault.App`**: interface Console textual, leitura mascarada da senha mestra e gerenciamento de ciclo de vida da sessão.
- **`tests/Vault.Tests`**: testes unitários (`Unit/`) e de segurança (`Security/`) com xUnit.

## Esquema de segurança

- **Envelope Encryption**: a senha mestra nunca é armazenada. Uma KEK de 256 bits é derivada com **Argon2id** (`64 MiB`, `t=3`, `p=4`, `salt` aleatório de 16 bytes) para proteger uma DEK aleatória de 256 bits via **AES-256-GCM**. A DEK protege o payload JSON usando outro nonce único de 96 bits.
- **AAD canônico**: os metadados públicos (`format`, `schemaVersion` e parâmetros do `kdf`) são serializados com prefixos de tamanho big-endian e autenticados como AAD no AES-256-GCM.
- **Falha fechada (*fail-closed*)**: qualquer erro de autenticação ou adulteração rejeita os dados integralmente e limpa buffers em memória.

## Comandos úteis

```powershell
# Compilar
dotnet build Vault.sln --no-restore

# Executar testes
dotnet test Vault.sln --no-build

# Executar a aplicação (cria data/vault.dat na raiz)
dotnet run --project src/Vault.App

# Publicar futuramente como executável independente (self-contained)
dotnet publish src/Vault.App -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

## Limitações conhecidas de segurança

A criptografia em repouso (**Argon2id + AES-256-GCM**) **não** protege contra:

- **Malware, keyloggers, rootkits e comprometimento do SO**: um atacante com controle da máquina pode capturar a senha mestra ou ler a memória enquanto o cofre estiver desbloqueado.
- **Memória gerenciada (.NET GC)**: `CryptographicOperations.ZeroMemory` limpa arrays de bytes explícitos (`KEK`, `DEK`, buffers de senha), mas `string` em .NET é imutável e pode permanecer no heap gerenciado, `pagefile` ou hibernação até coleta/sobrescrita pelo SO.
- **Força bruta offline**: se `vault.dat` for copiado, a resistência depende diretamente da entropia da senha mestra somada ao custo do Argon2id.
- **Vazamento de metadados**: tamanho do arquivo e parâmetros públicos do KDF permanecem visíveis.
- **Ataques de *rollback***: um atacante com acesso ao disco pode substituir o `vault.dat` atual por uma versão antiga válida.
- **Persistência física em SSDs**: o *wear leveling* pode manter cópias antigas em blocos físicos não sobrescritos.

## Próximas etapas (MVP)

1. Implementar CRUD de credenciais em `VaultService` (cadastrar, listar, consultar, editar e excluir) com re-gravação autenticada usando novo nonce.
2. Expandir a interface Console (`ConsoleMenu`) para as operações de credenciais e opções customizáveis do gerador de senhas.
3. Adicionar testes de integração do ciclo completo de CRUD e persistência entre sessões.
4. Calibrar (benchmark) os parâmetros do Argon2id na máquina de destino.
