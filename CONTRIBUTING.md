# Contributing

This repository holds the post-quantum migration toolkit. Bug reports, questions and patches from outside the project are welcome.

## A security problem

Do not open a public issue. Write to **security@aere.network**; [SECURITY.md](SECURITY.md) says what happens next.

## A bug or a question

Open an issue on [GitHub](https://github.com/AereNetwork2800/pqc-migration-toolkit/issues). Say what you ran, what you expected and what you got, with the version or commit. For something seen on the network, add the chain id and the block number.

## A change

1. For anything larger than a small fix, open an issue first, so that you do not spend a week on something we cannot take.
2. Fork the repository on GitHub, make the change on a branch and open a pull request. The canonical repository is on [git.aere.network](https://git.aere.network/aere-network/pqc-migration-toolkit); we apply accepted pull requests there, under your name as author, and GitHub follows.
3. Test it. `npm test`. It runs with no network.
4. Keep one subject per pull request, and explain why, not only what.

- A new rule in the scanner needs two fixtures: one it must report and one it must leave alone.

If you used an AI tool, that is fine. You answer for what you submit: read it, run it, and be ready to explain it.

## Licence

Your contribution is published under the licence of this repository: MIT. By opening a pull request you confirm that you have the right to submit it under that licence.

## What to expect

The project is small. Every report is read. We cannot promise a date for ordinary issues; security reports have the times stated in [SECURITY.md](SECURITY.md).
