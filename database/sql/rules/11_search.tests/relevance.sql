-- A small fictional library with the document a person would expect first
-- for each query. Run it before and after changing the ranking. The point is
-- the overall order, so all misses are reported together with what won.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/files.sql
\ir ../../helpers/blob.sql
SELECT context.search_set_languages(ARRAY['english', 'german']::regconfig[]);
INSERT INTO context.users (username) VALUES ('relevance');
SELECT set_config('myctx.user_id', context.resolve_user_id('relevance')::text, true);
SET LOCAL ROLE myctx_user;
SELECT set_config('myctx.scopes', 'console:full', true);

INSERT INTO context.records (space, title, body, tags, search_aliases) SELECT
  'relevance',
  *
FROM (
  VALUES
    (
      'Car insurance', 'Collision and liability cover for the blue hatchback. Policy DEMO-1042 renews in March.',
      ARRAY['insurance', 'car'], ARRAY['auto coverage', 'vehicle']
    ),
    (
      'Home insurance', 'Fire and flood cover for the house. Policy DEMO-2077 renews in June.',
      ARRAY['insurance', 'home'], '{}'
    ),
    (
      'Insurance reminders', repeat('Insurance insurance insurance. Pay the insurance bill. ', 20),
      ARRAY['reminder'], '{}'
    ),
    (
      'Passport renewal', 'Mom needs two photos and the old passport. The appointment takes twenty minutes.',
      ARRAY['travel'], ARRAY['travel document', 'id']
    ),
    (
      'Summer trip', 'Flights to Lisbon in July. Check that every passport is valid. Pack sun cream.',
      ARRAY['travel'], '{}'
    ),
    (
      'Wifi setup', 'The router is behind the bookcase. Restart it by holding the button for ten seconds.',
      ARRAY['home'], ARRAY['internet', 'network password']
    ),
    (
      'Boiler service', 'Lee serviced the boiler and replaced the pressure valve. Next visit in autumn.',
      ARRAY['home'], ARRAY['heating', 'hot water']
    ),
    (
      'Dentist visit', 'Harvey has two cavities. The dentist suggested braces next year.',
      ARRAY['health'], ARRAY['teeth', 'orthodontist']
    ),
    (
      'Vaccination record', 'Tetanus booster in 2024. Measles and polio are complete.',
      ARRAY['health'], ARRAY['shots', 'immunization']
    ),
    (
      'School calendar', repeat('Term dates, sports day and parent evenings. ', 60)
      || 'The violin recital is on the last Friday of May.', ARRAY['school'], '{}'
    ),
    (
      'Mietvertrag Berlin', 'Die Wohnung hat drei Zimmer. Die Kündigungsfrist beträgt drei Monate.',
      ARRAY['home'], ARRAY['lease', 'rental contract']
    ),
    ('Tax return', 'Upload the salary statements before the end of July.', ARRAY['money'], '{}'),
    ('Pancake recipe', 'Flour, milk, eggs and a pinch of salt. Rest the batter for ten minutes.', ARRAY['food'], '{}'),
    ('Garden notes', 'Plant tomatoes after the last frost. The green watering can leaks.', ARRAY['garden'], '{}'),
    ('Green card', 'The card arrived by mail and is in the safe.', ARRAY['immigration'], '{}'),
    ('Paper archive', 'Scans of old letters.', ARRAY['archive'], '{}'),
    -- Decoys share words with the queries but answer something else.
    ('Museum visit', 'A visit to the dinosaurs. Visit early.', ARRAY['weekend'], '{}'),
    ('Grandma visit', 'Bring flowers for the visit.', ARRAY['weekend'], '{}'),
    ('Zoo visit', 'The visit starts at the main gate.', ARRAY['weekend'], '{}'),
    ('How to iron a shirt', 'How to start: collar, cuffs, sleeves.', ARRAY['home'], '{}'),
    ('Music lessons', 'Recital rehearsal every Thursday.', ARRAY['school'], '{}'),
    ('Bicycle', 'Blue frame. Three gears.', ARRAY['sport'], '{}'),
    ('Shed', 'Ladder, bicycle, paint.', ARRAY['home'], '{}'),
    ('Cottage', 'Heating stays off.', ARRAY['weekend'], '{}'),
    ('Family planning', 'Calendar calendar calendar.', ARRAY['calendar'], ARRAY['calendar']),
    ('School lunch', 'The cafeteria closes early.', ARRAY['food'], '{}'),
    ('Weekend ideas', 'Try the Café near the station and walk back along the river.', ARRAY['weekend'], '{}')
) v (title, body, tags, search_aliases);
SELECT
  pg_temp.file(
    id,
    'washing-machine-warranty.pdf',
    'application/pdf',
    pg_temp.blob('sample'),
    p_description => 'Receipt for the kitchen appliance'
  )
FROM context.records
WHERE title = 'Paper archive';
INSERT INTO context.record_pages (version_id, checksum, extractor, page_no, body)
SELECT
  id,
  checksum,
  1,
  2,
  'The manufacturer repairs a broken drum motor free of charge for five years.'
FROM pg_temp.files;

DO $$
DECLARE
    misses text;
BEGIN
    SELECT string_agg(format('%s: %s, expected %s, got %s',kind,q,expected,coalesce(won,'nothing')),E'\n')
    INTO misses FROM (VALUES
        ('keywords','car insurance','Car insurance'),
        ('keywords','flood insurance','Home insurance'),
        ('keywords','lisbon flights','Summer trip'),
        ('keywords','passport photos','Passport renewal'),
        ('keywords','green card','Green card'),
        ('question','when does the car insurance renew','Car insurance'),
        ('question','how do I restart the router','Wifi setup'),
        ('question','who serviced the boiler','Boiler service'),
        ('question','what do I need for a new passport','Passport renewal'),
        ('question','what is the bicycle like','Bicycle'),
        ('question','how does the heating work','Boiler service'),
        ('question','how to make pancakes','Pancake recipe'),
        ('rare word','frost in july','Garden notes'),
        ('rare word','visit lisbon','Summer trip'),
        ('more of the query','insurance bill for the hatchback in march','Car insurance'),
        ('short note','recital','Music lessons'),
        ('title','calendar','School calendar'),
        ('accents','cafe','Weekend ideas'),
        ('word form','renewing passports','Passport renewal'),
        ('word form','tomato planting','Garden notes'),
        ('word form','taxes','Tax return'),
        ('typo','pasport renewal','Passport renewal'),
        ('typo','vacination','Vaccination record'),
        ('typo','pancke recipe','Pancake recipe'),
        ('prefix','insur hatch','Car insurance'),
        ('prefix','vacc','Vaccination record'),
        ('identifier','DEMO-2077','Home insurance'),
        ('identifier','1042','Car insurance'),
        ('late in a long body','violin recital','School calendar'),
        ('alias','heating','Boiler service'),
        ('alias','internet password','Wifi setup'),
        ('alias','rental contract','Mietvertrag Berlin'),
        ('second language','mietvertrag wohnung','Mietvertrag Berlin'),
        ('second language','kundigungsfrist','Mietvertrag Berlin'),
        ('phrase','"green card"','Green card'),
        ('exclusion','insurance -car -reminders','Home insurance'),
        ('exclusion','insurance -home -reminders','Car insurance'),
        ('file name','washing machine warranty','Paper archive'),
        ('file description','kitchen appliance','Paper archive'),
        ('file text','broken drum motor','Paper archive')
    ) c(kind,q,expected)
    LEFT JOIN LATERAL (
        SELECT string_agg(title,', ' ORDER BY n) AS won,min(title) FILTER (WHERE n=1) AS top
        FROM context.search(c.q,p_limit=>3) WITH ORDINALITY s(id,space,title,snippet,tags,external_key,
            starts_on,ends_on,version,updated_at,updated_by,score,match_type,n)
    ) r ON true
    -- Known miss. A common word in several titles beats a rare word in the
    -- text. When a ranking change fixes it, remove the exception.
    WHERE (top IS NOT DISTINCT FROM expected)=(q<>'visit lisbon') IS FALSE;
    IF misses IS NOT NULL THEN RAISE EXCEPTION E'Unexpected first result\n%',misses; END IF;
END;
$$;
ROLLBACK;
