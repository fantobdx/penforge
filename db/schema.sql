-- Schéma minimal pour l'historique des scans pentest.py.
-- Appliqué à chaque démarrage par le service db-init (docker-compose.yml) : CREATE TABLE IF NOT EXISTS.

CREATE TABLE IF NOT EXISTS scans (
    id SERIAL PRIMARY KEY,
    domain TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    ok_count INT,
    fail_count INT,
    skip_count INT
);

-- URL de la cible quand elle n'est pas un domaine nu (ex. https://host/app/<id>) ; NULL sinon.
ALTER TABLE scans ADD COLUMN IF NOT EXISTS target_url TEXT;

CREATE TABLE IF NOT EXISTS scan_steps (
    id SERIAL PRIMARY KEY,
    scan_id INT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    step_id TEXT NOT NULL,
    label TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('OK', 'FAIL', 'SKIP')),
    report_path TEXT,
    report_content TEXT,
    note TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS scan_steps_scan_id_idx ON scan_steps(scan_id);

-- File d'attente : un job par domaine, consommé par le worker de pentest.py.
CREATE TABLE IF NOT EXISTS jobs (
    id SERIAL PRIMARY KEY,
    domain TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    scan_id INT REFERENCES scans(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS jobs_status_id_idx ON jobs(status, id);

-- Outil en cours d'exécution, affiché dans la file d'attente du web.
ALTER TABLE scans ADD COLUMN IF NOT EXISTS current_step TEXT;

-- Sortie brute de chaque scan, relue en direct par la page de logs du web.
CREATE TABLE IF NOT EXISTS scan_logs (
    id BIGSERIAL PRIMARY KEY,
    scan_id INT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    line TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS scan_logs_scan_id_idx ON scan_logs(scan_id, id);

ALTER TABLE scan_logs ADD COLUMN IF NOT EXISTS step_id TEXT;
CREATE INDEX IF NOT EXISTS scan_logs_step_idx ON scan_logs(scan_id, step_id, id);

-- Contrôle depuis le web (arrêter / reprendre / relancer un outil), orchestré par Celery.
ALTER TABLE scan_steps DROP CONSTRAINT IF EXISTS scan_steps_status_check;
ALTER TABLE scan_steps ADD CONSTRAINT scan_steps_status_check
    CHECK (status IN ('OK', 'FAIL', 'SKIP', 'RUNNING', 'STOPPED'));
ALTER TABLE scan_steps ADD COLUMN IF NOT EXISTS task_id TEXT;

ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_status_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_status_check
    CHECK (status IN ('queued', 'running', 'done', 'failed', 'stopped', 'pending'));

-- Pool de ports Tor partagé entre les workers Celery : une étape active = un port loué le
-- temps de son exécution. Repeuplée au démarrage du worker (TRUNCATE puis insertion des
-- ports courants), donc toujours cohérente avec SCAN_WORKERS actuel.
CREATE TABLE IF NOT EXISTS tor_instances (
    port INT PRIMARY KEY,
    locked_by_task_id TEXT
);

-- Sauter l'étape en cours sans arrêter tout le scan (web et MCP) : flag coopératif, lu par
-- pentest.run() à chaque réveil périodique comme stop_requested (jobs.status = 'stopped'), mais
-- porté par la ligne scan_steps elle-même : une nouvelle étape = une nouvelle ligne RUNNING,
-- donc toujours à false pour l'étape suivante, sans remise à zéro explicite nécessaire.
ALTER TABLE scan_steps ADD COLUMN IF NOT EXISTS skip_requested BOOLEAN NOT NULL DEFAULT false;

-- Findings automatiques extraits par pentest.py après chaque étape (wpscan, nuclei, sqlmap…).
-- Alimentée par pentest._analyze_step_output(), lue par pentest-mcp scan_findings.
CREATE TABLE IF NOT EXISTS findings (
    id SERIAL PRIMARY KEY,
    scan_id INT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    step_id TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    title TEXT NOT NULL,
    detail TEXT,
    recommendation TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS findings_scan_id_idx ON findings(scan_id);
-- Statut de vérification IA (pentest/steps/ai_investigate.py) : candidate -> confirmed|rejected|
-- inconclusive. NULL pour les findings extraits par les parseurs des outils.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verification TEXT
    CHECK (verification IN ('candidate', 'confirmed', 'rejected', 'inconclusive'));
-- Base déjà créée avec l'ancienne contrainte (sans 'inconclusive') : la remplacer explicitement,
-- le ADD COLUMN IF NOT EXISTS ci-dessus étant un no-op si la colonne existe déjà.
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_verification_check;
ALTER TABLE findings ADD CONSTRAINT findings_verification_check
    CHECK (verification IN ('candidate', 'confirmed', 'rejected', 'inconclusive'));
ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence TEXT;
-- Capture d'écran Playwright (chemin relatif au dossier du scan) prouvant le finding dans le rapport.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS screenshot TEXT;

-- Commandes prêtes à copier, construites avec les valeurs réelles d'un finding (URL, user/pass,
-- paramètre, payload...). Alimentée par pentest.commands.*/pentest.chaining.*, lue par scan.html,
-- l'export et pentest-mcp scan_findings. NULL/[] si aucune commande pertinente pour ce finding.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS commands JSONB;

-- Priorité d'exécution du scan : 1 (Urgente) → 3 (Haute) → 5 (Normale) → 7 (Basse) → 9 (Arrière-plan).
-- Convertie en priorité Celery à l'envoi de chaque tâche (10 - priority).
ALTER TABLE scans ADD COLUMN IF NOT EXISTS priority SMALLINT NOT NULL DEFAULT 5;

-- Limite le nombre de domaines scannés simultanément (config.MAX_CONCURRENT_DOMAINS), même principe
-- que tor_instances : un job n'est dispatché à Celery que s'il réserve un slot libre ; sinon il reste
-- 'pending' (cf. jobs_status_check) jusqu'à ce qu'un scan terminé en libère un (worker/scheduler.py).
-- Repeuplée au démarrage du worker (TRUNCATE puis insertion), donc toujours cohérente avec
-- MAX_CONCURRENT_DOMAINS actuel.
CREATE TABLE IF NOT EXISTS domain_slots (
    slot INT PRIMARY KEY,
    locked_by_job_id INT REFERENCES jobs(id) ON DELETE SET NULL
);

-- Sérialise chaque outil entre domaines : un step_id donné ne peut être actif que pour un seul
-- scan à la fois sur toute la machine (sinon, avec MAX_CONCURRENT_DOMAINS scans en parallèle, un
-- même outil tournerait simultanément sur plusieurs cibles). Même principe que tor_instances /
-- domain_slots. Keyspace ouvert (noms d'étapes), donc acquisition par UPSERT auto-amorçante ; vidée
-- au démarrage du worker pour récupérer les verrous fuités par un crash précédent.
CREATE TABLE IF NOT EXISTS tool_locks (
    step_id TEXT PRIMARY KEY,
    locked_by_task_id TEXT
);

-- Score de confiance d'un finding automatique (0-100) : généralisation des heuristiques anti-bruit
-- de pentest.runner (baseline ffuf/dirb, flood de réponses) et des catégories "candidat à vérifier
-- manuellement" (idor/auth_bypass/open_redirect). 100 = valeur par défaut (pas de signal de doute).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS confidence SMALLINT NOT NULL DEFAULT 100
    CHECK (confidence BETWEEN 0 AND 100);

-- Profil de cible structuré, alimenté par pentest.targeting.update_profile() après whatweb/nmap :
-- technologies détectées, CMS identifié, ports ouverts. Lu par pentest.chaining.pending_skips()
-- pour sauter les scanners CMS concurrents non pertinents, et envoyé au step ai_triage.
ALTER TABLE scans ADD COLUMN IF NOT EXISTS target_profile JSONB NOT NULL DEFAULT '{}';

-- Décisions du step ai_triage (triage piloté par un LLM, optionnel) : jamais exécutées
-- directement, seulement lues par pentest.chaining.pending_skips() comme les règles de contenu
-- câblées en dur.
CREATE TABLE IF NOT EXISTS ai_triage_decisions (
    id SERIAL PRIMARY KEY,
    scan_id INT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    step_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('skip', 'keep')),
    reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ai_triage_decisions_scan_id_idx ON ai_triage_decisions(scan_id);
