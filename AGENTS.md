# AGENTS.md for plexus-sec-dispatcher

The [Codehaus Plexus contributing guide](https://github.com/codehaus-plexus/.github/blob/master/CONTRIBUTING.md) covers the build, formatting, compatibility and pull requests. In short: one concern per pull request, a bug fix carries a test that fails without it, ask on the issue before changing public API, and report vulnerabilities privately. This file adds only what is easy to miss here.

- Component names are user data. Encrypted values and settings files contain the `@Named` name of the dispatcher, cipher and password source, as in `{[name=master,cipher=AES/GCM/NoPadding,version=4.0]...}`. Never rename one; add a new name beside it.
- The salt and IV lengths, iteration count and key size in `AESGCMNoPadding` are not stored in the encrypted value, so changing one makes existing values unreadable. The cipher tests decrypt only what they have just encrypted and do not catch this. Add a new cipher instead.
- The files in `src/test/legacy` and the encrypted strings in the legacy tests were created with Maven 3.9.9. Do not regenerate them.
- `src/main/mdo/settings-security.mdo` generates the settings classes, the XSD and the site's Settings page. Change and document settings there.
- Tests read the `masterPassword` system property and the `MASTER_PASSWORD` environment variable. Surefire sets both to `masterPw`; an IDE run needs them too.

