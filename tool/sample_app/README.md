# sample_app

Fixture for the `content_hash_check` harness. Loads one of every asset type
through every API path and publishes `window.__contentHashJson` (see
`lib/main.dart`). `lib/main_deferred.dart` is the deferred-import variant.
`variants/` holds per-version images the harness swaps in before building.

Build it by hand to poke at the output:

```sh
flutter build web --web-content-hash --dart-define=APP_VERSION=v1
```
