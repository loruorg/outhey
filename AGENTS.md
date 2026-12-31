# Outhey

Read DESIGN.md for the web interface. The API and workers share the Cargo workspace in backend.
The Astro site and React application are in web. The browser calls /api/v1 on the same origin.
Register new REST resources in the versioned OpenAPI router. Use a new migration number for each schema change.
