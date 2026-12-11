/* Supabase connection for the RSVP form (index.html) and the responses page (rsvp.html).
   Both values come from Supabase: Project Settings -> API Keys.
   The publishable key is meant to be public: the database rules in
   supabase/setup.sql only let it add replies, and reading needs the passcode.
   Never put a secret (sb_secret_...) or service_role key here. */
window.SUPABASE = {
  url: 'https://syfcizhotkbycsknqgvl.supabase.co',
  key: 'sb_publishable__wY10y7sLwrOabF0EnCi3g_CSVhRVC6'
};
