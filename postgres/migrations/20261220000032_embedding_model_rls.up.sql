-- Owner-only registry. Runtime roles have only the narrow definer functions.
ALTER TABLE context.embedding_models ENABLE ROW LEVEL SECURITY;
