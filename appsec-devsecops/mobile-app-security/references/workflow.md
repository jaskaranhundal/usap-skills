# Mobile app review workflow

## Get readable files

- **Source tree:** use the merged manifest from the build output. Libraries add components that your own manifest does not show.
- **APK:** decode it first; the manifest inside is binary. Check the release build, not the debug build.
- **iOS:** convert the property list with `plutil -convert xml1 Info.plist`.

## Review

1. Run the tool on the configuration files.
2. Answer the code facts in the script's header by reading the code: token storage, TLS checks, WebViews, link handling, logging.
3. Ask the server team, or test with your own account, whether the server refuses what the app hides.
4. Search the package for keys. Report the kind and place of a key, never its value.

## Release decision

| Highest finding | Decision |
|---|---|
| critical or high | Hold the release |
| medium | Release with a dated fix |
| low, or none and nothing unknown | Release |

Old versions stay installed for months. If a shipped version is affected, plan a server-side block or a forced update.

## Sources

- [OWASP MASVS](https://mas.owasp.org/MASVS/)
- [Android: network security configuration](https://developer.android.com/training/articles/security-config)
