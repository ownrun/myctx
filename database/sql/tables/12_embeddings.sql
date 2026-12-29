-- Vectors for semantic search, and the queue that keeps them current.

-- Owner-only registry. Runtime roles have only the narrow definer functions.
-- Distances are not comparable between embedding models. Let the owner set
-- how far a match may be for each model. NULL uses the default.
CREATE TABLE context.embedding_models (
  name context.embedding_profile PRIMARY KEY,
  model context.embedding_model_key NOT NULL UNIQUE,
  dimensions integer NOT NULL CHECK (dimensions >= 2 AND dimensions <= 4096),
  modality text DEFAULT 'text' NOT NULL CHECK (modality = 'text'),
  trusted_local boolean NOT NULL,
  state context.embedding_model_state NOT NULL,
  failed_passes bigint DEFAULT 0 NOT NULL,
  last_failure_at timestamptz,
  purged_at timestamptz,
  max_distance double precision CHECK (max_distance > 0::double precision AND max_distance <= 2::double precision),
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

-- The pieces of the current version. Page 0 is the title and text of a document, or the name and
-- description of a file. Any other page is one of record_pages.
CREATE TABLE context.record_chunks (
  version_id uuid NOT NULL,
  record_id uuid NOT NULL,
  model context.embedding_model_key NOT NULL,
  extractor integer NOT NULL,
  page_no integer NOT NULL CHECK (page_no >= 0 AND page_no <= 100),
  chunk_no integer NOT NULL CHECK (chunk_no >= 0),
  start_char integer NOT NULL CHECK (start_char >= 0),
  end_char integer NOT NULL,
  embedding real[] NOT NULL,
  PRIMARY KEY (version_id, model, extractor, page_no, chunk_no),
  CONSTRAINT record_chunks_version FOREIGN KEY (version_id, record_id)
  REFERENCES context.record_versions (id, record_id) ON DELETE CASCADE,
  CONSTRAINT record_chunks_page CHECK (page_no = 0 AND extractor = 0 OR page_no > 0 AND extractor > 0),
  CONSTRAINT record_chunks_end CHECK (end_char >= start_char),
  CONSTRAINT record_chunks_embedding CHECK (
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
CREATE INDEX record_chunks_record ON context.record_chunks (record_id);
ALTER TABLE context.record_chunks ENABLE ROW LEVEL SECURITY;

-- Track the shape of each backfill, including the unregistered default.
CREATE TABLE context.embedding_queue_state (
  profile context.embedding_profile PRIMARY KEY,
  model context.embedding_model_key NOT NULL,
  protected boolean NOT NULL,
  extractors integer[] NOT NULL,
  last_seen timestamptz DEFAULT '-infinity' NOT NULL
);
ALTER TABLE context.embedding_queue_state ENABLE ROW LEVEL SECURITY;

-- A job is one changed record per profile, regardless of how many pages were
-- uploaded. Only IDs and scheduling metadata are durable. Workers still
-- select the exact missing inputs in the enrolling user's transaction.
CREATE TABLE context.embedding_work (
  profile context.embedding_profile NOT NULL,
  record_id uuid NOT NULL REFERENCES context.records (id) ON DELETE CASCADE,
  ready_at timestamptz DEFAULT clock_timestamp() NOT NULL,
  lease uuid UNIQUE,
  writer uuid,
  PRIMARY KEY (profile, record_id)
);
CREATE INDEX embedding_work_ready ON context.embedding_work (profile, ready_at, record_id);
CREATE INDEX embedding_work_record ON context.embedding_work (record_id);
ALTER TABLE context.embedding_work ENABLE ROW LEVEL SECURITY;
