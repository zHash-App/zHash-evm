# zHash

zHash is an Ethereum smart-contract wallet. The wallet has no Ethereum private key. Each spend reveals one 32-byte secret. The router stores SHA-256 of the current secret, checks a commitment, rotates the controller, and then asks the wallet to perform the call.

This code is not audited. It is not a mainnet wallet.

## License

These contracts are licensed under the **Business Source License 1.1** (`BUSL-1.1`). The full text is [LICENSE](LICENSE). Each source file carries `SPDX-License-Identifier: BUSL-1.1`.

| | |
| --- | --- |
| Licensor | zHash |
| Licensed work | `src/zHash.sol` and `src/zHashRouter.sol` |
| Copyright | © 2026 zHash |
| Additional Use Grant | None |
| Change date | 6 December 2030, or the fourth anniversary of the first public distribution of a version, whichever comes first |
| Change license | [MIT License](licenses/MIT_LICENSE) |

You may copy, modify, and use this code outside production. Production use is not granted. On the change date the Business Source License ends and the MIT License applies.

`BUSL-1.1` is a source-available license. It is not an open-source license until that change date.

## Layout

```text
LICENSE                  Business Source License 1.1
licenses/MIT_LICENSE     license that applies on the change date
src/zHash.sol            wallet: holds the assets and performs the call
src/zHashRouter.sol      router: commitments, controller, and spend
```

`zHashRouter` creates one wallet proxy per controller and authorizes every spend. `zHash` holds the assets and performs the call. The proxy address is the CREATE2 address of the controller, so it is known before the wallet is created.

## Build

From this directory, with [Foundry](https://book.getfoundry.sh/):

```bash
forge build
```

Solidity 0.8.28, Cancun, optimizer enabled.
