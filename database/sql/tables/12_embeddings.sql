-- Vectors for semantic search, and the queue that keeps them current.

-- Owner-only registry. Runtime roles have only the narrow definer functions.
-- Distances are not comparable between embedding models. Let the owner set
-- how far a match may be for each model. NULL uses the default.
CREATE TABLE context.embedding_models (
  name text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
  model text NOT NULL CHECK (length(model) >= 1 AND length(model) <= 128) UNIQUE,
  dimensions integer NOT NULL CHECK (dimensions >= 2 AND dimensions <= 4096),
  modality text DEFAULT 'text' NOT NULL CHECK (modality = 'text'),
  trusted_local boolean NOT NULL,
  state text NOT NULL,
  failed_passes bigint DEFAULT 0 NOT NULL,
  last_failure_at timestamptz,
  purged_at timestamptz,
  max_distance double precision CHECK (max_distance > 0::double precision AND max_distance <= 2::double precision),
  CONSTRAINT embedding_models_state_check CHECK (state IN ('indexing', 'active', 'standby', 'retired')),
  CONSTRAINT embedding_models_check CHECK (purged_at IS NULL OR state = 'retired')
);
CREATE UNIQUE INDEX embedding_models_one_active ON context.embedding_models (state) WHERE state = 'active';
ALTER TABLE context.embedding_models ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.embedding_users (
  user_id uuid PRIMARY KEY REFERENCES context.users (id) ON DELETE CASCADE,
  include_files boolean DEFAULT FALSE NOT NULL
);
ALTER TABLE context.embedding_users ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.embedding_circles (
  circle context.circle_name PRIMARY KEY REFERENCES context.circles (name) ON DELETE CASCADE,
  include_files boolean DEFAULT FALSE NOT NULL
);
ALTER TABLE context.embedding_circles ENABLE ROW LEVEL SECURITY;

CREATE TABLE context.document_embeddings (
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  model text NOT NULL CHECK (length(model) >= 1 AND length(model) <= 128),
  chunk_no integer NOT NULL CHECK (chunk_no >= 0),
  start_char integer NOT NULL CHECK (start_char >= 0),
  end_char integer NOT NULL,
  embedding real[] NOT NULL,
  PRIMARY KEY (document_id, model, chunk_no),
  CONSTRAINT document_embeddings_check CHECK (end_char >= start_char),
  CONSTRAINT document_embeddings_embedding_check CHECK (
    array_ndims(embedding) = 1
    AND array_lower(embedding, 1) = 1
    AND cardinality(embedding) >= 2
    AND cardinality(embedding) <= 4096
    AND CASE
      WHEN model ~~ 'compatible/v1/%' THEN split_part(model, '/', 3) = cardinality(embedding)::text
      ELSE cardinality(embedding) = 1024
    END
    AND array_position(embedding, NULL::real) IS NULL
    AND ('-Infinity'::real < all(embedding))
    AND ('Infinity'::real > all(embedding))
    AND (0::real <> any(embedding))
  )
);
ALTER TABLE context.document_embeddings ENABLE ROW LEVEL SECURITY;

-- The source is a top-level key (no file), a filename (page 0) or a
-- passage on an extracted page. Only documents have title/body vectors.
CREATE TABLE context.target_embeddings (
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  model text NOT NULL,
  chunk_no integer NOT NULL,
  start_char integer NOT NULL,
  end_char integer NOT NULL,
  embedding real[] NOT NULL,
  file_id uuid REFERENCES vault.files (id) ON DELETE CASCADE,
  label text NOT NULL,
  page_no integer NOT NULL CHECK (page_no >= 0 AND page_no <= 100),
  extractor integer NOT NULL,
  CONSTRAINT target_embeddings_check CHECK (page_no = 0 AND extractor = 0 OR file_id IS NOT NULL AND extractor > 0),
  CONSTRAINT document_embeddings_check CHECK (end_char >= start_char),
  CONSTRAINT document_embeddings_chunk_no_check CHECK (chunk_no >= 0),
  CONSTRAINT document_embeddings_embedding_check CHECK (
    array_ndims(embedding) = 1
    AND array_lower(embedding, 1) = 1
    AND cardinality(embedding) >= 2
    AND cardinality(embedding) <= 4096
    AND CASE
      WHEN model ~~ 'compatible/v1/%' THEN split_part(model, '/', 3) = cardinality(embedding)::text
      ELSE cardinality(embedding) = 1024
    END
    AND array_position(embedding, NULL::real) IS NULL
    AND ('-Infinity'::real < all(embedding))
    AND ('Infinity'::real > all(embedding))
    AND (0::real <> any(embedding))
  ),
  CONSTRAINT document_embeddings_model_check CHECK (length(model) >= 1 AND length(model) <= 128),
  CONSTRAINT document_embeddings_start_char_check CHECK (start_char >= 0)
);
-- A label can be too long for an index entry, so index its hash.
CREATE UNIQUE INDEX target_embeddings_source ON context.target_embeddings (
  document_id, model, file_id, md5(label), extractor, page_no, chunk_no
) NULLS NOT DISTINCT;
CREATE INDEX target_embeddings_file ON context.target_embeddings (file_id);
ALTER TABLE context.target_embeddings ENABLE ROW LEVEL SECURITY;

-- Track the shape of each backfill, including the unregistered default.
CREATE TABLE context.embedding_queue_state (
  profile text PRIMARY KEY,
  model text NOT NULL,
  protected boolean NOT NULL,
  extractors integer[] NOT NULL,
  last_seen timestamptz DEFAULT '-infinity' NOT NULL
);
ALTER TABLE context.embedding_queue_state ENABLE ROW LEVEL SECURITY;

-- A job is one dirty parent per profile, regardless of how many pages were
-- uploaded. Only IDs and scheduling metadata are durable. Workers still
-- select the exact missing inputs in the enrolling user's transaction.
CREATE TABLE context.embedding_work (
  profile text NOT NULL,
  document_id uuid NOT NULL REFERENCES context.documents (id) ON DELETE CASCADE,
  ready_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  lease uuid UNIQUE,
  writer uuid,
  PRIMARY KEY (profile, document_id)
);
CREATE INDEX embedding_work_ready ON context.embedding_work (profile, ready_at, document_id);
CREATE INDEX embedding_work_parent ON context.embedding_work (document_id);
ALTER TABLE context.embedding_work ENABLE ROW LEVEL SECURITY;
