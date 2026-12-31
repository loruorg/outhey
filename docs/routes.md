# API route coverage

60 of 61 `v1` modules register routes. The `config` module has no HTTP routes. Use `outhey doctor` to check local settings.

The `route_registration_seam` test verifies this count and checks each registered module for a path into the router.
