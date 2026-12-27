-- Derived terms must follow edits, grants and languages in the same transaction.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_hits.sql
INSERT INTO context.users (username) VALUES ('term_owner'), ('term_reader');
SELECT context.search_set_languages('{}');
DO $$
DECLARE
    owner_id uuid := context.resolve_user_id('term_owner');
    reader_id uuid := context.resolve_user_id('term_reader');
    doc uuid;
    file uuid;
    wrong text;
BEGIN
    SET LOCAL ROLE myctx_user;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    doc := context.add_record('document', 'term_owner', 'Café notes');
    file := context.add_record('file', 'term_owner', 'Résumé_scan01.txt', 'Garage doors', p_mime=>'text/plain',
        p_checksum=>pg_temp.blob('test'), p_prefix=>'jobs/old');
    IF NOT EXISTS (SELECT FROM context.record_titles WHERE record_id=doc
                   AND normalized='cafe notes' AND words @@ to_tsquery('simple','cafe & notes')) THEN
        RAISE EXCEPTION 'missing normalized terms';
    END IF;
    -- A file matches by its name, also by a part of a word, by its description and by its path.
    SELECT string_agg(q,', ') INTO wrong FROM unnest(ARRAY['resume','scan','can01','garage','jobs','"resume scan01"']) q
        WHERE NOT EXISTS (SELECT FROM pg_temp.hits(q) WHERE id=file);
    IF wrong IS NOT NULL THEN RAISE EXCEPTION 'file not found by: %',wrong; END IF;
    PERFORM pg_temp.save(doc, p_title => 'Other title'), pg_temp.save(file, p_title => 'summary.txt', p_body => '', p_prefix => '');
    SELECT string_agg(q,', ') INTO wrong FROM unnest(ARRAY['cafe','resume','can01','garage','jobs']) q
        WHERE EXISTS (SELECT FROM pg_temp.hits(q));
    IF wrong IS NOT NULL OR NOT EXISTS (SELECT FROM pg_temp.hits('summary') WHERE id=file)
       OR NOT EXISTS (SELECT FROM context.record_titles WHERE record_id=doc AND normalized='other title') THEN
        RAISE EXCEPTION 'stale terms after edit: %',wrong;
    END IF;
    INSERT INTO context.record_members(record_id,user_id,role) VALUES(doc,reader_id,'read');
    PERFORM set_config('myctx.user_id',reader_id::text,true);
    IF ARRAY(SELECT record_id FROM context.record_titles) IS DISTINCT FROM ARRAY[doc] THEN
        RAISE EXCEPTION 'a grant did not expose the terms of its record alone';
    END IF;
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    DELETE FROM context.record_members WHERE record_id=doc AND user_id=reader_id;
    PERFORM set_config('myctx.user_id',reader_id::text,true);
    IF EXISTS (SELECT FROM context.record_titles) THEN
        RAISE EXCEPTION 'terms remained visible after revocation';
    END IF;
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    IF EXISTS (SELECT FROM pg_temp.hits('others') WHERE match_type<>'fuzzy') THEN RAISE EXCEPTION 'a word form matched without a language'; END IF;
    RESET ROLE;

    -- The function that sets the languages also fills what an upgrade left empty, and counts as no change.
    DELETE FROM context.record_titles;
    DELETE FROM context.search_vocab;
    UPDATE context.record_texts SET search_tsv='' WHERE record_id=doc;
    PERFORM context.search_set_languages(ARRAY['english']::regconfig[]);
    IF NOT EXISTS (SELECT FROM pg_temp.hits('others') WHERE id=doc AND match_type<>'fuzzy')
       OR NOT EXISTS (SELECT FROM pg_temp.hits('sumary') WHERE id=file)
       OR EXISTS (SELECT FROM context.records r LEFT JOIN context.record_titles t ON t.record_id=r.id
                  WHERE t.terms IS DISTINCT FROM context.title_terms(r))
       OR (SELECT revision FROM context.records WHERE id=doc)<>2 THEN
        RAISE EXCEPTION 'a language change did not rebuild the terms';
    END IF;
    -- With the same languages too, although no list of words changes.
    PERFORM context.search_set_languages(ARRAY['english']::regconfig[]);
    IF NOT EXISTS (SELECT FROM pg_temp.hits('sumary') WHERE id=file) THEN
        RAISE EXCEPTION 'setting the same languages emptied the list of words';
    END IF;
END;
$$;
ROLLBACK;
