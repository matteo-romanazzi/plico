# Changelog

What changed in each version of Plico, newest first. The layout follows
[Keep a Changelog](https://keepachangelog.com).

## [0.1.0] - Unreleased

The first version.

### Added

- A desktop window (work in progress): make, stamp and open a plico, preview and
  extract its files, and share or check a proof. A plico is only saved once you
  stamp it.
- In the window: new folders, renaming, permanent deleting, and
  showing a plico or folder in Explorer.
- A Settings screen in the window, which is portable: everything it remembers
  stays in a `plico-data` folder beside the program.
- In the window, a plico's file name can be hidden, when making it or later, so
  that only its password shows it.

The command-line tool can also:

- Seal one file or several with a password, and have an independent timestamp
  authority date them.
- Type a note and seal it the same way.
- Open a plico, check it and get your files back.
- Check the date alone, without the password.
- Add newer proof that the authority's certificate had not been cancelled.
- A list of timestamp authorities that need no account.
- Open standard formats, so a plico can be checked without Plico.
