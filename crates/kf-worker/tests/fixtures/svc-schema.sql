-- svc's schema after its migration PrepareRunsForWorkers1781580000000. Made by scripts/update-test-schema.sh, do not edit.
SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;
CREATE SCHEMA runner_v1;
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp" WITH SCHEMA public;
CREATE TYPE public.agent_status_enum AS ENUM (
    'PENDING_REGISTRATION',
    'ACTIVE',
    'REVOKED'
);
CREATE TYPE public.alerts_kind_enum AS ENUM (
    'AUTH_EXPIRED',
    'AUTH_RECOVERED',
    'RUN_FAILED',
    'RUN_RECOVERED',
    'RATE_LIMIT_HIGH',
    'SLO_BREACH',
    'MAINTENANCE_WINDOW',
    'DLQ_DEPTH',
    'SCHEMA_MISMATCH',
    'BUDGET_THRESHOLD_WARNING',
    'BUDGET_THRESHOLD_CUTOFF'
);
CREATE TYPE public.alerts_severity_enum AS ENUM (
    'CRITICAL',
    'ERROR',
    'WARNING',
    'INFO',
    'SUCCESS'
);
CREATE TYPE public.alerts_source_enum AS ENUM (
    'SYSTEM',
    'CONNECTOR',
    'FLOW',
    'RUN',
    'USER'
);
CREATE TYPE public.assist_message_role AS ENUM (
    'USER',
    'ASSISTANT',
    'TOOL',
    'SYSTEM'
);
CREATE TYPE public.assist_mode_enum AS ENUM (
    'DISABLED',
    'ORG_KEY',
    'PLATFORM_KEY'
);
CREATE TYPE public.assist_provider_enum AS ENUM (
    'ANTHROPIC',
    'OLLAMA',
    'OPENAI'
);
CREATE TYPE public.channel_kind_enum AS ENUM (
    'SLACK',
    'DISCORD',
    'TELEGRAM',
    'HTTP'
);
CREATE TYPE public.connector_instances_environment_enum AS ENUM (
    'SANDBOX',
    'PRODUCTION'
);
CREATE TYPE public.connector_instances_lastteststatus_enum AS ENUM (
    'VERIFIED',
    'FAILED',
    'NOT_TESTED'
);
CREATE TYPE public.connectors_authtype_enum AS ENUM (
    'OAUTH2',
    'API_KEY',
    'BASIC',
    'MTLS_OAUTH2',
    'NONE',
    'SFTP',
    'S3_ACCESS_KEY',
    'BOT_TOKEN',
    'BEARER',
    'OAUTH2_CLIENT_CREDENTIALS',
    'AZURE_BLOB_KEY',
    'SALESFORCE_USERPASS',
    'GOOGLE_OAUTH2',
    'OLLAMA_CONNECTION',
    'TWILIO',
    'AWS_SNS',
    'DISCORD_WEBHOOK',
    'SENDGRID_API_KEY',
    'SMTP',
    'POSTGRES_USERPASS',
    'MYSQL_USERPASS',
    'MSSQL_USERPASS',
    'ZENDESK_API_TOKEN',
    'ZENDESK_OAUTH2',
    'GOOGLE_SERVICE_ACCOUNT',
    'AWS_ACCESS_KEY',
    'DATABRICKS_PAT',
    'GITHUB_APP',
    'GITHUB_PAT',
    'KAFKA_SASL',
    'MICROSOFT_OAUTH2',
    'SNOWFLAKE_KEYPAIR',
    'SNOWFLAKE_PASSWORD',
    'AIRTABLE_PAT',
    'AIRTABLE_OAUTH2',
    'NOTION_INTERNAL',
    'NOTION_OAUTH2',
    'JIRA_API_TOKEN',
    'JIRA_OAUTH2',
    'SHOPIFY_ACCESS_TOKEN',
    'SHOPIFY_OAUTH2',
    'INTERCOM_ACCESS_TOKEN',
    'INTERCOM_OAUTH2',
    'LINEAR_API_KEY',
    'LINEAR_OAUTH2',
    'REDIS_CONNECTION',
    'RABBITMQ_USERPASS',
    'PAYPAL_OAUTH2',
    'QUICKBOOKS_OAUTH2',
    'XERO_OAUTH2',
    'MARKETO_OAUTH2',
    'SFMC_OAUTH2',
    'PINTEREST_OAUTH2',
    'LINKEDIN_OAUTH2',
    'RINGCENTRAL_OAUTH2',
    'ZOOM_OAUTH2',
    'PAYLOCITY_OAUTH2',
    'COUPA_OAUTH2',
    'CVENT_OAUTH2',
    'AZURE_COSMOS_KEY',
    'MONGODB_CONNECTION_STRING',
    'WOOCOMMERCE_API_KEY',
    'ANAPLAN_BASIC',
    'DOMO_OAUTH2',
    'LDAP_BIND',
    'SUGARCRM_OAUTH2',
    'ZOOMINFO_PKI',
    'ADROLL_OAUTH2',
    'ONELOGIN_OAUTH2',
    'SALESFORCE_CLIENT_CREDENTIALS',
    'GUSTO_OAUTH2',
    'SQUARE_OAUTH2',
    'MONDAY_OAUTH2',
    'DOCUSIGN_OAUTH2'
);
CREATE TYPE public.connectors_category_enum AS ENUM (
    'COMMUNICATIONS',
    'FINANCE',
    'LLM',
    'DATA',
    'DEVTOOLS',
    'OTHER',
    'STORAGE',
    'GOOGLE',
    'MICROSOFT',
    'AMAZON',
    'HRIS',
    'CRM_SALES',
    'ECOMMERCE',
    'PROJECT_MANAGEMENT',
    'SUPPORT'
);
CREATE TYPE public.connectors_status_enum AS ENUM (
    'ALPHA',
    'BETA',
    'GA',
    'DEPRECATED'
);
CREATE TYPE public.consent_ack_mode_enum AS ENUM (
    'PER_USER',
    'ORG'
);
CREATE TYPE public.consent_feature_key_enum AS ENUM (
    'COMMUNITY_TEMPLATES',
    'COMMUNITY_FORUM'
);
CREATE TYPE public.consent_frequency_enum AS ENUM (
    'ONCE',
    'EVERY_TIME'
);
CREATE TYPE public.consent_gate_type_enum AS ENUM (
    'FEATURE',
    'APP_WIDE'
);
CREATE TYPE public.consent_notice_status_enum AS ENUM (
    'DRAFT',
    'ACTIVE',
    'ARCHIVED'
);
CREATE TYPE public.conversation_role_enum AS ENUM (
    'USER',
    'ASSISTANT',
    'SYSTEM'
);
CREATE TYPE public.destination_kind_enum AS ENUM (
    'S3',
    'SFTP',
    'LOCAL_FS'
);
CREATE TYPE public.flow_dependency_edges_edgekind_enum AS ENUM (
    'FLOW_USES_CONNECTOR_INSTANCE',
    'FLOW_USES_SECRET_REF'
);
CREATE TYPE public.flow_dependency_edges_sourcetype_enum AS ENUM (
    'FLOW',
    'CONNECTOR_INSTANCE',
    'SECRET_REF'
);
CREATE TYPE public.flow_dependency_edges_targettype_enum AS ENUM (
    'FLOW',
    'CONNECTOR_INSTANCE',
    'SECRET_REF'
);
CREATE TYPE public.flow_diagnosis_status_enum AS ENUM (
    'PENDING',
    'RUNNING',
    'COMPLETED',
    'FAILED'
);
CREATE TYPE public.flow_run_kind_enum AS ENUM (
    'FULL',
    'PARTIAL',
    'SINGLE_VERTEX'
);
CREATE TYPE public.flow_todo_kind_enum AS ENUM (
    'TODO',
    'IDEA'
);
CREATE TYPE public.mcp_server_flow_kind_enum AS ENUM (
    'INCLUDE',
    'EXCLUDE'
);
CREATE TYPE public.mcp_server_mode_enum AS ENUM (
    'SELECTED',
    'ALL_EXCEPT'
);
CREATE TYPE public.notifications_type_enum AS ENUM (
    'CREDIT_THRESHOLD',
    'CREDIT_CUTOFF',
    'CREDIT_OVERAGE',
    'TIER_RATE_CHANGE'
);
CREATE TYPE public.oauth_client_kind_enum AS ENUM (
    'DYNAMIC',
    'CONFIDENTIAL'
);
CREATE TYPE public.org_vault_status_enum AS ENUM (
    'UNINITIALIZED',
    'ACTIVE',
    'LOCKED',
    'STRANDED'
);
CREATE TYPE public.permission_enum AS ENUM (
    'SUPER_ADMIN_SUPER_ADMIN',
    'PLATFORM_ADMIN',
    'PLATFORM_IMPERSONATE',
    'ORGANIZATION_READ',
    'ORGANIZATION_UPDATE',
    'ORGANIZATION_DELETE',
    'FLOW_READ',
    'FLOW_EDIT',
    'FLOW_EXECUTE',
    'FLOW_PUBLISH',
    'FLOW_DELETE',
    'MEMBERSHIP_MANAGE',
    'SECRET_MANAGE',
    'MANAGE_ORG_VAULT',
    'VIEW_ORG_VAULT_STATUS',
    'TEMPLATE_CREATE_PLATFORM',
    'TEMPLATE_CREATE_ORG',
    'TEMPLATE_EDIT',
    'TEMPLATE_DELETE',
    'CATEGORY_MANAGE',
    'ASSIST_PLATFORM_CONFIGURE',
    'ASSIST_ORG_CONFIGURE',
    'CONNECTOR_MANAGE',
    'DASHBOARD_VIEW',
    'PRO_SERVICE_QUOTE_SUBMIT',
    'PRO_SERVICE_QUOTE_VIEW',
    'PRO_SERVICE_QUOTE_ADMIN',
    'ORG_DEPENDENCY_GRAPH_READ',
    'ORG_DEPENDENCY_GRAPH_ADMIN',
    'ORG_BUDGET_MANAGE',
    'AGENT_CREATE',
    'AGENT_READ',
    'AGENT_UPDATE',
    'AGENT_DELETE',
    'CONSENT_NOTICE_MANAGE',
    'FLUX_PRICING_CONFIGURE',
    'FLUX_PRICING_VIEW',
    'TIER_CONFIGURE',
    'TIER_VIEW',
    'TIER_MODEL_DISCLOSE',
    'PROVIDER_ALLOWLIST_MANAGE',
    'BILLING_MANAGE',
    'MCP_SERVER_READ',
    'MCP_SERVER_MANAGE',
    'CONNECTOR_APP_CONFIGURE'
);
CREATE TYPE public.principal_type_enum AS ENUM (
    'SLACK_USER',
    'KF_USER',
    'EXTERNAL'
);
CREATE TYPE public.quote_close_reason_enum AS ENUM (
    'RESOLVED',
    'REJECTED_BY_REQUESTER',
    'REJECTED_BY_ADMIN'
);
CREATE TYPE public.quote_status_enum AS ENUM (
    'OPEN',
    'IN_PROGRESS',
    'CLOSED'
);
CREATE TYPE public.role_enum AS ENUM (
    'VIEWER',
    'MEMBER',
    'OPERATOR',
    'ADMIN',
    'OWNER',
    'PLATFORM_ADMIN',
    'SUPER_ADMIN'
);
CREATE TYPE public.run_priority_tier_enum AS ENUM (
    'HIGH',
    'DEFAULT',
    'LOW'
);
CREATE TYPE public.run_status_enum AS ENUM (
    'QUEUED',
    'RUNNING',
    'SUCCEEDED',
    'FAILED',
    'TIMED_OUT',
    'CANCELLED'
);
CREATE TYPE public.run_trigger_enum AS ENUM (
    'API',
    'MANUAL_UI',
    'MANUAL_RERUN',
    'WEBHOOK',
    'SCHEDULE',
    'MCP',
    'TEMPLATE_TEST',
    'POLLING',
    'STREAMING',
    'ASSIST'
);
CREATE TYPE public.secret_access_logs_action_enum AS ENUM (
    'READ',
    'WRITE',
    'DELETE',
    'AUTH_FAILED',
    'KEK_INIT',
    'KEK_ROTATE',
    'KEK_VERIFY',
    'KEK_LOCK',
    'KEK_RECOVER',
    'DEK_WRAP',
    'DEK_UNWRAP',
    'MIGRATION_WRAP',
    'MIGRATION_ROLLBACK',
    'MIGRATION_DESTROY',
    'PHASE1_FALLBACK',
    'KEK_AUTO_UNSEAL'
);
CREATE TYPE public.secret_access_logs_actortype_enum AS ENUM (
    'USER',
    'WORKER',
    'SYSTEM',
    'AGENT'
);
CREATE TYPE public.secret_access_logs_source_enum AS ENUM (
    'SVC',
    'RUNNER'
);
CREATE TYPE public.secret_kind_enum AS ENUM (
    'API_KEY',
    'OAUTH_TOKEN',
    'DB_PASSWORD',
    'WEBHOOK_SECRET',
    'GENERIC',
    'POLLING_SECRET'
);
CREATE TYPE public.secret_made_for_enum AS ENUM (
    'CONNECTION',
    'OAUTH',
    'ASSIST_USER',
    'ASSIST_ORG',
    'BILLING'
);
CREATE TYPE public.secret_ref_migration_state_enum AS ENUM (
    'PHASE1',
    'MIGRATING',
    'PHASE2'
);
CREATE TYPE public.template_attribution_enum AS ENUM (
    'ORG_NAME',
    'ANONYMOUS'
);
CREATE TYPE public.template_report_reason_enum AS ENUM (
    'MALICIOUS',
    'BROKEN',
    'INAPPROPRIATE',
    'PII_EXPOSED',
    'OTHER'
);
CREATE TYPE public.template_report_status_enum AS ENUM (
    'OPEN',
    'RESOLVED'
);
CREATE TYPE public.template_review_status_enum AS ENUM (
    'SCANNING',
    'LIVE',
    'PENDING_REVIEW',
    'REJECTED',
    'SUSPENDED'
);
CREATE TYPE public.templates_scope_enum AS ENUM (
    'PLATFORM',
    'ORG',
    'COMMUNITY'
);
CREATE TYPE public.templates_status_enum AS ENUM (
    'ACTIVE',
    'ARCHIVED'
);
CREATE TYPE public.tier_routings_tier_key_enum AS ENUM (
    'SWIFT',
    'FOCUS',
    'DEEP'
);
CREATE TYPE public.trigger_disabled_reason_enum AS ENUM (
    'VERTEX_REMOVED',
    'FLOW_DELETED'
);
CREATE TYPE public.triggers_kind_enum AS ENUM (
    'WEBHOOK',
    'SCHEDULE',
    'QUEUE',
    'MANUAL',
    'POLLING',
    'STREAMING'
);
CREATE TYPE public.vertex_result_status_enum AS ENUM (
    'PENDING',
    'BUILDING',
    'BUILT',
    'CACHED',
    'FAILED',
    'FAILED_HANDLED',
    'SKIPPED',
    'TIMED_OUT',
    'CANCELLED'
);
CREATE TYPE public.webhook_deliveries_result_enum AS ENUM (
    'ACCEPTED',
    'SIGNATURE_INVALID',
    'REPLAY_WINDOW_EXPIRED',
    'PAYLOAD_TOO_LARGE',
    'TRIGGER_DISABLED',
    'NOT_FOUND',
    'BAD_REQUEST',
    'ERROR',
    'FLOW_DELETED',
    'TRIGGER_UNPUBLISHED',
    'CHALLENGE',
    'EVENT_NOT_SELECTED'
);
CREATE TYPE public.webhook_direction_enum AS ENUM (
    'inbound',
    'outbound'
);
CREATE FUNCTION public.check_secret_value_change() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
      DECLARE
        in_use integer;
      BEGIN
        IF TG_OP = 'UPDATE' THEN
          IF NEW."vaultPath" IS DISTINCT FROM OLD."vaultPath" THEN
            IF current_setting('kf.secret_value_move', true) IS DISTINCT FROM NEW."organizationId"::text THEN
              RAISE EXCEPTION 'VAULT_KEY_CHANGE_REFUSED: secret % has its value at another path by now', NEW."secretRefId";
            END IF;
          ELSIF (NEW."migrationState" = 'MIGRATING' AND OLD."migrationState" <> 'MIGRATING') OR (NEW."migrationState" <> 'PHASE2' AND OLD."migrationState" = 'PHASE2') THEN
            RAISE EXCEPTION 'VAULT_KEY_CHANGE_REFUSED: secret % is not migrated at the path it has', NEW."secretRefId";
          ELSIF NEW."kekVersion" > OLD."kekVersion" THEN
            IF current_setting('kf.vault_key_change', true) IS DISTINCT FROM NEW."organizationId"::text OR NOT EXISTS (
              SELECT 1 FROM "organization_vault_handovers" h WHERE h."organizationId" = NEW."organizationId" AND h."toKekVersion" = NEW."kekVersion" AND h."completedAt" IS NULL
            ) THEN
              RAISE EXCEPTION 'VAULT_KEY_CHANGE_REFUSED: secret % was not re-encrypted through a handover', NEW."secretRefId";
            END IF;
          ELSIF NEW."wrappedDek" IS DISTINCT FROM OLD."wrappedDek" THEN
            -- A new value at the same path: that is how an earlier version of svc stores one.
            NEW."valueVersion" := OLD."valueVersion" + 1;
          END IF;
        END IF;
        IF NEW."migrationState" = 'PHASE2' THEN
          -- Held until the end of the transaction, so that no key change ends in between.
          SELECT v."kekVersion" INTO in_use FROM "organization_vaults" v WHERE v."organizationId" = NEW."organizationId" FOR SHARE;
          IF NEW."kekVersion" < in_use THEN
            RAISE EXCEPTION 'VAULT_KEY_CHANGE_REFUSED: secret % would be under a key of before the last key change', NEW."secretRefId";
          END IF;
        END IF;
        RETURN NEW;
      END $$;
CREATE FUNCTION public.check_vault_key_change() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
      BEGIN
        IF NEW."kekVersion" IS DISTINCT FROM OLD."kekVersion" OR NEW."canaryCiphertext" IS DISTINCT FROM OLD."canaryCiphertext" THEN
          IF NOT EXISTS (
            SELECT 1 FROM "organization_vault_handovers" h
             WHERE h."organizationId" = NEW."organizationId" AND h."toKekVersion" = NEW."kekVersion" AND h."toCanaryCiphertext" = NEW."canaryCiphertext" AND h."completedAt" IS NOT NULL
          ) THEN
            RAISE EXCEPTION 'VAULT_KEY_CHANGE_REFUSED: the key of organization % was not changed through a handover', NEW."organizationId";
          END IF;
          IF EXISTS (SELECT 1 FROM "secret_refs" r WHERE r."organizationId" = NEW."organizationId" AND r."migrationState" = 'PHASE2' AND r."kekVersion" < NEW."kekVersion") THEN
            RAISE EXCEPTION 'VAULT_KEY_CHANGE_REFUSED: organization % has secrets under the key before', NEW."organizationId";
          END IF;
        ELSIF NEW."pendingKekVersion" IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM "organization_vault_handovers" h
           WHERE h."organizationId" = NEW."organizationId" AND h."toKekVersion" = NEW."pendingKekVersion" AND h."toCanaryCiphertext" = NEW."pendingCanaryCiphertext" AND h."completedAt" IS NULL
        ) THEN
          RAISE EXCEPTION 'VAULT_KEY_CHANGE_REFUSED: the change of the key of organization % has no handover', NEW."organizationId";
        END IF;
        RETURN NEW;
      END $$;
CREATE FUNCTION public.connector_instances_made_for() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
      BEGIN
        UPDATE "secret_refs" SET "madeFor" = 'OAUTH' WHERE "secretRefId" = NEW."secretRefId" AND "organizationId" = NEW."organizationId" AND "madeFor" IS NULL;
        RETURN NULL;
      END $$;
CREATE FUNCTION public.flow_runs_compute_attempts() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
      DECLARE
        now_ms bigint := floor(extract(epoch FROM clock_timestamp()) * 1000);
        attempts jsonb := COALESCE(OLD."computeAttempts", '[]');
        for_agent boolean := OLD."executionTargetAgentId" IS NOT NULL;
        measured bigint;
        shown bigint;
        lost boolean;
        wrote boolean := NOT COALESCE(OLD."unwrittenNonce" = OLD."enqueueNonce", false) OR COALESCE(OLD."wroteNonce" = OLD."enqueueNonce", false);
        seen timestamptz := COALESCE(OLD."heartbeatAt", OLD."startedAt");
        seen_ms bigint := floor(extract(epoch FROM seen) * 1000);
        ms bigint;
        ended jsonb;
        one_event constant bigint := 600000;
      BEGIN
        IF NEW."status" = 'RUNNING' THEN
          NEW."computeAttempts" := attempts || jsonb_build_object('attempt', NEW."attempt", 'start', now_ms);
          RETURN NEW;
        END IF;
        -- Without an open entry the attempt began before this trigger was there.
        measured := GREATEST(0, now_ms - COALESCE((attempts -> -1 ->> 'start')::bigint, floor(extract(epoch FROM OLD."startedAt") * 1000)));
        lost := NOT for_agent AND CASE
          WHEN NEW."status" = 'QUEUED' THEN COALESCE(OLD."unwrittenNonce" = OLD."enqueueNonce" AND NEW."unwrittenNonce" IS NULL, false)
          ELSE COALESCE(NEW."error" ->> 'type' = 'worker_lost' AND NOT NEW."error" ? 'details', false) END;
        shown := floor(extract(epoch FROM (CASE
          WHEN lost OR (for_agent AND NEW."error" ->> 'type' = 'agent_stale_heartbeat') THEN seen
          ELSE NEW."finishedAt" END) - OLD."startedAt") * 1000);
        -- The worker reads its clock just before it claims the run, hence the five seconds.
        ms := CASE WHEN shown BETWEEN 0 AND measured + 5000 THEN shown ELSE COALESCE(measured, 0) END;
        ended := jsonb_build_object('attempt', OLD."attempt", 'ms', ms);
        IF wrote THEN
          ended := ended || '{"wrote": true}';
        END IF;
        IF lost THEN
          ended := ended || jsonb_build_object('lost', true, 'seen', seen_ms);
          IF NOT wrote AND NOT attempts @> '[{"wrote": true}]' AND NOT EXISTS (
            SELECT FROM "flow_runs" r, jsonb_array_elements(r."computeAttempts") a
             WHERE r."flowId" = OLD."flowId" AND r."computeAttempts" @> '[{"lost": true}]' AND r."enqueuedAt" > now() - interval '90 days'
               AND (a ->> 'seen')::bigint < seen_ms - one_event AND NOT a ? 'stopped'
          ) THEN
            ended := ended || '{"free": true}';
          END IF;
        ELSIF NEW."status" = 'QUEUED' AND NEW."keptComputeMs" > 0 THEN
          ended := ended || jsonb_build_object('kept', LEAST(NEW."keptComputeMs", ms));
        END IF;
        NEW."keptComputeMs" := NULL;
        IF attempts -> -1 ? 'start' THEN
          attempts := attempts - (-1);
        END IF;
        NEW."computeAttempts" := attempts || ended;
        RETURN NEW;
      END $$;
CREATE FUNCTION public.flow_runs_compute_loss_allowance() RETURNS trigger
    LANGUAGE plpgsql
    AS $_$
      DECLARE
        entry jsonb := NEW."computeAttempts" -> -1;
        ms bigint := (entry ->> 'ms')::bigint;
        setting text;
        allowance bigint := 600;
        used bigint;
        over bigint;
      BEGIN
        IF OLD."stoppedNonce" = OLD."enqueueNonce" THEN
          entry := entry || CASE WHEN entry @> '{"wrote": true}' THEN '{"stopped": true}'::jsonb ELSE '{"stopped": true, "free": true}' END;
        ELSIF entry @> '{"free": true}' THEN
          PERFORM pg_advisory_xact_lock(hashtextextended('compute_loss_allowance:' || OLD."organizationId", 0));
          SELECT "value" INTO setting FROM "platform_settings" WHERE "key" = 'compute_loss_allowance_minutes';
          IF setting ~ '^\s*\d{1,9}\s*$' THEN
            allowance := setting::bigint;
          END IF;
          SELECT COALESCE(sum((a ->> 'ms')::bigint - COALESCE((a ->> 'overAllowance')::bigint, 0)), 0) INTO used
            FROM "flow_runs" r, jsonb_array_elements(r."computeAttempts") a
           WHERE r."organizationId" = OLD."organizationId" AND r."computeAttempts" @> '[{"lost": true}]' AND r."enqueuedAt" > now() - interval '90 days'
             AND (a ? 'overAllowance' OR a @> '{"free": true}') AND NOT a ? 'stopped'
             AND (a ->> 'seen')::bigint > extract(epoch FROM now() - interval '30 days') * 1000;
          over := LEAST(ms, used + ms - allowance * 60000);
          IF over > 0 THEN
            entry := (entry - 'free') || jsonb_build_object('overAllowance', over);
          END IF;
        END IF;
        NEW."computeAttempts" := jsonb_set(NEW."computeAttempts", '{-1}', entry);
        RETURN NEW;
      END $_$;
CREATE FUNCTION public.list_value_of_deleted_secret() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
      BEGIN
        INSERT INTO "secret_value_purges" ("vaultPath", "organizationId", "plaintext", "destroyAfter")
        VALUES (OLD."vaultPath", OLD."organizationId", OLD."migrationState" <> 'PHASE2', now() + interval '7 days')
        ON CONFLICT ("vaultPath") DO NOTHING;
        RETURN NULL;
      END $$;
CREATE FUNCTION public.secret_refs_made_for() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
      BEGIN
        NEW."madeFor" := CASE
      WHEN starts_with(NEW."name", 'connector-instance:') THEN 'CONNECTION'
      WHEN starts_with(NEW."name", '__assist_user_key__') THEN 'ASSIST_USER'
      WHEN starts_with(NEW."name", '__assist_org_key__') THEN 'ASSIST_ORG'
      WHEN starts_with(NEW."name", 'token-svc/') THEN 'BILLING' END::"secret_made_for_enum";
        RETURN NEW;
      END $$;
CREATE FUNCTION runner_v1.beat_worker(p_worker_id text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  BEGIN
    UPDATE "runner_v1"."workers" SET "heartbeatAt" = now() WHERE "workerId" = p_worker_id;
    RETURN FOUND;
  END $$;
CREATE FUNCTION runner_v1.claim_next_run(p_worker_id text, p_runner_version text, p_runner_instance_id text, p_nonce uuid) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    SET lock_timeout TO '2s'
    AS $$
  DECLARE
    v_worker record;
    v_steps jsonb;
    v_tier public.run_priority_tier_enum;
    v_found public.run_priority_tier_enum;
    v_last uuid;
    v_org uuid;
    v_from uuid;
    v_wrapped boolean;
    v_claimed jsonb;
    v_busy jsonb := '[]';
    v_item jsonb;
  BEGIN
    IF p_nonce IS NULL THEN
      RAISE EXCEPTION 'A claim needs a nonce.' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    -- With one snapshot for the whole transaction the count under the lock would be an old one.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
      RAISE EXCEPTION 'Runs are claimed in READ COMMITTED only.' USING ERRCODE = 'invalid_transaction_state';
    END IF;
    SELECT w."tiers", w."claims", w."lastHigh", w."lastDefault", w."lastLow", w."steps" INTO v_worker FROM "runner_v1"."workers" w WHERE w."workerId" = p_worker_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'The worker % is not registered.', p_worker_id USING ERRCODE = 'KF002';
    END IF;
    v_steps := v_worker."steps" || '{}'; -- unpacked once, not at each use
    <<tiers>>
    FOREACH v_tier IN ARRAY (CASE v_worker."claims" % 10 WHEN 4 THEN '{DEFAULT,HIGH,LOW}' WHEN 9 THEN '{LOW,HIGH,DEFAULT}' ELSE '{HIGH,DEFAULT,LOW}' END)::public.run_priority_tier_enum[] LOOP
      CONTINUE WHEN NOT v_tier = ANY(v_worker."tiers");
      v_last := CASE v_tier WHEN 'HIGH' THEN v_worker."lastHigh" WHEN 'DEFAULT' THEN v_worker."lastDefault" ELSE v_worker."lastLow" END;
      v_from := v_last;
      v_wrapped := false;
      LOOP
        -- Not `"priorityTier" = v_tier`: any index by organization would do for that, and Postgres might read all runs of
        -- the table along it to find that none waits in this tier. Only the index of the queue has this order.
        SELECT q."organizationId", q."priorityTier" INTO v_org, v_found FROM "public"."flow_runs" q
         WHERE q."status" = 'QUEUED' AND q."executionTargetAgentId" IS NULL AND q."stepSetId" IS NOT NULL AND q."priorityTier" = v_tier AND q."organizationId" > v_from ORDER BY q."organizationId" LIMIT 1;
        IF v_found IS DISTINCT FROM v_tier OR (v_wrapped AND v_org > v_last) THEN
          EXIT WHEN v_wrapped;
          v_wrapped := true;
          -- No organization has this id.
          v_from := '00000000-0000-0000-0000-000000000000';
          CONTINUE;
        END IF;
        v_from := v_org;
        CONTINUE WHEN NOT EXISTS (
          SELECT FROM "public"."organizations" o
           WHERE o."organizationId" = v_org AND "runner_v1"."has_room"(v_org, o."runsMaxConcurrent")
             AND EXISTS (SELECT FROM "runner_v1"."startable_run"(v_org, v_tier, o."isActive", v_steps)));
        v_claimed := "runner_v1"."claim_of"(v_org, v_tier, v_steps, false, p_worker_id, p_runner_version, p_runner_instance_id, p_nonce::text);
        IF v_claimed = '"busy"' THEN
          v_busy := v_busy || jsonb_build_object('org', v_org, 'tier', v_tier);
          v_claimed := NULL;
        END IF;
        EXIT tiers WHEN v_claimed IS NOT NULL;
      END LOOP;
    END LOOP;
    -- Others claim at this moment in every organization that has something. Without this, only one
    -- worker at a time would find work in an installation with one organization.
    IF v_claimed IS NULL THEN
      FOR v_item IN SELECT b FROM jsonb_array_elements(v_busy) WITH ORDINALITY x(b, n) ORDER BY n LIMIT 5 LOOP
        v_org := v_item ->> 'org';
        v_tier := v_item ->> 'tier';
        v_claimed := "runner_v1"."claim_of"(v_org, v_tier, v_steps, true, p_worker_id, p_runner_version, p_runner_instance_id, p_nonce::text);
        v_claimed := NULLIF(v_claimed, '"busy"');
        EXIT WHEN v_claimed IS NOT NULL;
      END LOOP;
    END IF;
    IF v_claimed IS NOT NULL THEN
      UPDATE "runner_v1"."workers" w
         SET "claims" = w."claims" + 1, "heartbeatAt" = now(),
             "lastHigh" = CASE WHEN v_tier = 'HIGH' THEN v_org ELSE w."lastHigh" END,
             "lastDefault" = CASE WHEN v_tier = 'DEFAULT' THEN v_org ELSE w."lastDefault" END,
             "lastLow" = CASE WHEN v_tier = 'LOW' THEN v_org ELSE w."lastLow" END
       WHERE w."workerId" = p_worker_id;
    END IF;
    RETURN v_claimed;
  END $$;
CREATE FUNCTION runner_v1.claim_of(p_organization_id uuid, p_tier public.run_priority_tier_enum, p_steps jsonb, p_wait boolean, p_worker_id text, p_runner_version text, p_runner_instance_id text, p_nonce text) RETURNS jsonb
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  DECLARE
    v_key bigint := hashtextextended('claim_run:' || p_organization_id, 0);
    v_org record;
    v_run record;
    v_claimed jsonb;
  BEGIN
    IF p_wait THEN
      PERFORM pg_advisory_xact_lock(v_key);
    ELSIF NOT pg_try_advisory_xact_lock(v_key) THEN
      RETURN '"busy"';
    END IF;
    -- Under the lock everything is looked at again: each statement sees what others have committed by now.
    SELECT o."isActive", o."runsMaxConcurrent" INTO v_org FROM "public"."organizations" o WHERE o."organizationId" = p_organization_id;
    IF "runner_v1"."has_room"(p_organization_id, v_org."runsMaxConcurrent") THEN
      SELECT * INTO v_run FROM "runner_v1"."startable_run"(p_organization_id, p_tier, v_org."isActive", p_steps);
      -- svc may cancel the run or its organization may be suspended at this moment, so the conditions stand here, too.
      UPDATE "public"."flow_runs" r
         SET "status" = 'RUNNING', "workerId" = p_worker_id, "runnerVersion" = p_runner_version, "runnerInstanceId" = p_runner_instance_id,
             "startedAt" = clock_timestamp(), "heartbeatAt" = clock_timestamp(), "enqueueNonce" = p_nonce, "unwrittenNonce" = p_nonce, "updatedDate" = now()
       WHERE r."flowRunId" = v_run."flowRunId" AND r."enqueuedAt" = v_run."enqueuedAt" AND r."status" = 'QUEUED' AND r."executionTargetAgentId" IS NULL
         AND (r."attempt" > 1 OR EXISTS (SELECT FROM "public"."organizations" o WHERE o."organizationId" = r."organizationId" AND o."isActive"))
         AND NOT EXISTS (SELECT FROM "public"."flows" f WHERE f."flowId" = r."flowId" AND f."deletedDate" IS NOT NULL)
      RETURNING jsonb_build_object('flowRunId', r."flowRunId", 'organizationId', r."organizationId", 'flowId', r."flowId", 'priorityTier', r."priorityTier",
                                   'attempt', r."attempt", 'enqueueNonce', r."enqueueNonce", 'startedAt', r."startedAt") INTO v_claimed;
    END IF;
    IF v_claimed IS NULL THEN
      -- Only going back to before the block gives the lock free before the end of the transaction.
      RAISE EXCEPTION USING ERRCODE = 'KF001';
    END IF;
    RETURN v_claimed;
  EXCEPTION
    WHEN SQLSTATE 'KF001' THEN RETURN NULL;
    WHEN lock_not_available THEN RETURN '"busy"';
  END $$;
CREATE FUNCTION runner_v1.claimed_run(p_worker_id text, p_nonce uuid) RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT jsonb_build_object('flowRunId', r."flowRunId", 'organizationId', r."organizationId", 'flowId', r."flowId", 'priorityTier', r."priorityTier",
                              'attempt', r."attempt", 'enqueueNonce', r."enqueueNonce", 'startedAt', r."startedAt")
      FROM "public"."flow_runs" r
     WHERE r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."workerId" = p_worker_id AND r."enqueueNonce" = p_nonce::text
  $$;
CREATE FUNCTION runner_v1.count_waiting_by_tier() RETURNS TABLE(tier text, waiting integer)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    WITH queued AS (
      SELECT r."organizationId", r."priorityTier"::text AS tier, count(*) AS runs, count(*) FILTER (WHERE r."attempt" > 1) AS begun
        FROM "public"."flow_runs" r WHERE r."status" = 'QUEUED' AND r."executionTargetAgentId" IS NULL AND r."stepSetId" IS NOT NULL AND COALESCE(r."retryAvailableAt", r."enqueuedAt") <= now() GROUP BY 1, 2
    ), running AS (
      SELECT r."organizationId", count(*) AS runs FROM "public"."flow_runs" r WHERE r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL GROUP BY 1
    ), may AS (
      SELECT q.tier, CASE WHEN o."isActive" THEN q.runs ELSE q.begun END AS runs,
             o."runsMaxConcurrent" - COALESCE(r.runs, 0)
               - COALESCE(sum(CASE WHEN o."isActive" THEN q.runs ELSE q.begun END) OVER (
                   PARTITION BY q."organizationId" ORDER BY array_position(ARRAY['HIGH', 'DEFAULT', 'LOW'], q.tier) ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) AS free
        FROM queued q JOIN "public"."organizations" o USING ("organizationId") LEFT JOIN running r USING ("organizationId")
    )
    SELECT t, COALESCE((SELECT sum(greatest(0, least(m.runs, m.free)))::int FROM may m WHERE m.tier = t), 0) FROM unnest(ARRAY['HIGH', 'DEFAULT', 'LOW']) t
  $$;
CREATE FUNCTION runner_v1.find_stale_running(p_stale_after_s integer) RETURNS TABLE("flowRunId" uuid, "organizationId" uuid, "flowId" uuid, "priorityTier" text, attempt integer, "maxRetries" integer, "autoRetry" boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT r."flowRunId", r."organizationId", r."flowId", r."priorityTier"::text, r."attempt", r."maxRetries", r."autoRetry"
      FROM "public"."flow_runs" r WHERE r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND (r."heartbeatAt" < now() - make_interval(secs => p_stale_after_s) OR (r."heartbeatAt" IS NULL AND COALESCE(r."startedAt", r."enqueuedAt") < now() - make_interval(secs => p_stale_after_s))) LIMIT 500
  $$;
CREATE FUNCTION runner_v1.find_unserviceable_runs(p_worker_stale_after_s integer, p_waiting_for_s integer) RETURNS TABLE("flowRunId" uuid, "organizationId" uuid, "flowId" uuid, "priorityTier" text, "missingSteps" text[])
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    WITH alive AS MATERIALIZED (
      SELECT w."tiers", w."steps" FROM "runner_v1"."workers" w WHERE w."heartbeatAt" > now() - make_interval(secs => p_worker_stale_after_s)
    ), kinds AS MATERIALIZED (
      SELECT DISTINCT q."priorityTier", q."stepSetId" FROM "public"."flow_runs" q WHERE q."status" = 'QUEUED' AND q."executionTargetAgentId" IS NULL AND q."stepSetId" IS NOT NULL
    ), nobodys AS MATERIALIZED (
      SELECT k."priorityTier", k."stepSetId",
             ARRAY(SELECT s FROM unnest(x."steps") s WHERE NOT EXISTS (SELECT FROM alive a WHERE k."priorityTier" = ANY(a."tiers") AND a."steps" ? s)) AS missing
        FROM kinds k LEFT JOIN "runner_v1"."step_sets" x USING ("stepSetId")
       WHERE NOT EXISTS (SELECT FROM alive a WHERE k."priorityTier" = ANY(a."tiers") AND a."steps" ?& x."steps")
    )
    (SELECT r."flowRunId", r."organizationId", r."flowId", r."priorityTier"::text, n.missing
       FROM nobodys n JOIN "public"."flow_runs" r ON r."priorityTier" = n."priorityTier" AND r."stepSetId" = n."stepSetId"
      WHERE r."status" = 'QUEUED' AND r."executionTargetAgentId" IS NULL AND COALESCE(r."retryAvailableAt", r."enqueuedAt") < now() - make_interval(secs => p_waiting_for_s)
      LIMIT 500)
    UNION ALL
    (SELECT r."flowRunId", r."organizationId", r."flowId", r."priorityTier"::text, NULL::text[]
       FROM "public"."flow_runs" r
      WHERE r."status" = 'QUEUED' AND r."executionTargetAgentId" IS NULL AND r."stepSetId" IS NULL AND COALESCE(r."retryAvailableAt", r."enqueuedAt") < now() - make_interval(secs => p_waiting_for_s)
      LIMIT 500)
  $$;
CREATE FUNCTION runner_v1.finish_run(p_flow_run_id uuid, p_nonce uuid, p_status text, p_result jsonb, p_error jsonb, p_ended_ms_ago bigint DEFAULT 0) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  DECLARE v_ended jsonb;
  BEGIN
    IF p_status IS NULL OR p_status NOT IN ('SUCCEEDED', 'FAILED', 'TIMED_OUT', 'CANCELLED') THEN
      RAISE EXCEPTION 'A run can''t end as %.', p_status USING ERRCODE = 'invalid_parameter_value';
    END IF;
    UPDATE "public"."flow_runs" r
       SET "status" = p_status::public.run_status_enum, "result" = p_result, "error" = p_error, "updatedDate" = now(),
           "finishedAt" = greatest(r."startedAt", clock_timestamp() - greatest(p_ended_ms_ago, 0) * interval '1 millisecond')
     WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."enqueueNonce" = p_nonce::text
    RETURNING jsonb_build_object('organizationId', r."organizationId", 'flowId', r."flowId", 'finishedAt', r."finishedAt") INTO v_ended;
    RETURN v_ended;
  END $$;
CREATE FUNCTION runner_v1.get_platform_setting(p_key text) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT s."value" FROM "public"."platform_settings" s WHERE s."key" = p_key AND p_key IN ('schema_validate_timeout_ms')
  $$;
CREATE FUNCTION runner_v1.get_run_for_execution(p_flow_run_id uuid, p_nonce uuid) RETURNS jsonb
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT to_jsonb(r) - '{result,error,computeAttempts,computeChargedAt,keptComputeMs,stoppedNonce,wroteNonce,unwrittenNonce,totalCostMicros,unpricedCallCount}'::text[]
           || jsonb_build_object('organizationIsActive', o."isActive")
      FROM "public"."flow_runs" r JOIN "public"."organizations" o ON o."organizationId" = r."organizationId"
     WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."enqueueNonce" = p_nonce::text
  $$;
CREATE FUNCTION runner_v1.get_secret_refs(p_flow_run_id uuid, p_nonce uuid, p_secret_ref_ids uuid[]) RETURNS TABLE("secretRefId" uuid, "organizationId" uuid, "isActive" boolean, "vaultPath" text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT s."secretRefId", s."organizationId", s."isActive", s."vaultPath"
      FROM "public"."flow_runs" r JOIN "public"."secret_refs" s ON s."organizationId" = r."organizationId"
     WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."enqueueNonce" = p_nonce::text AND s."secretRefId" = ANY(p_secret_ref_ids)
  $$;
CREATE FUNCTION runner_v1.give_back_run(p_flow_run_id uuid, p_nonce uuid, p_as_new_attempt boolean) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  BEGIN
    UPDATE "public"."flow_runs" r
       SET "status" = 'QUEUED', "attempt" = r."attempt" + CASE WHEN p_as_new_attempt THEN 1 ELSE 0 END, "rescueAttempt" = 0, "startedAt" = NULL, "finishedAt" = NULL, "error" = NULL,
           "enqueueNonce" = gen_random_uuid(), "retryAvailableAt" = NULL, "unwrittenNonce" = NULL, "updatedDate" = now()
     WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."enqueueNonce" = p_nonce::text AND r."unwrittenNonce" = r."enqueueNonce" AND r."cancelRequestedAt" IS NULL;
    RETURN FOUND;
  END $$;
CREATE FUNCTION runner_v1.has_room(p_organization_id uuid, p_limit integer) RETURNS boolean
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT count(*) < p_limit FROM (
      SELECT FROM "public"."flow_runs" r WHERE r."organizationId" = p_organization_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL LIMIT greatest(p_limit, 0)) x
  $$;
CREATE FUNCTION runner_v1.heartbeat(p_flow_run_id uuid, p_nonce uuid) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  BEGIN
    UPDATE "public"."flow_runs" r SET "heartbeatAt" = now() WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."enqueueNonce" = p_nonce::text;
    RETURN FOUND;
  END $$;
CREATE FUNCTION runner_v1.persist_vertex_config_hashes(p_flow_run_id uuid, p_nonce uuid, p_hashes jsonb) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  BEGIN
    UPDATE "public"."flow_runs" r SET "vertexConfigHashes" = p_hashes, "updatedDate" = now() WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."enqueueNonce" = p_nonce::text;
    RETURN FOUND;
  END $$;
CREATE FUNCTION runner_v1.record_first_write(p_flow_run_id uuid, p_nonce uuid, p_harmless boolean) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  BEGIN
    UPDATE "public"."flow_runs" r SET "wroteNonce" = r."enqueueNonce", "unwrittenNonce" = CASE WHEN p_harmless THEN r."unwrittenNonce" END WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."enqueueNonce" = p_nonce::text;
    RETURN FOUND;
  END $$;
CREATE FUNCTION runner_v1.record_stop(p_flow_run_ids uuid[], p_nonces uuid[]) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  DECLARE v_count int;
  BEGIN
    UPDATE "public"."flow_runs" r SET "stoppedNonce" = r."enqueueNonce" FROM unnest(p_flow_run_ids, p_nonces) a(p_flow_run_id, p_nonce) WHERE r."flowRunId" = a.p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."enqueueNonce" = a.p_nonce::text;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
  END $$;
CREATE FUNCTION runner_v1.register_worker(p_worker_id text, p_tiers text[], p_steps text[], p_runner_version text DEFAULT NULL::text, p_runner_instance_id text DEFAULT NULL::text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  BEGIN
    IF COALESCE(p_worker_id, '') = '' OR COALESCE(cardinality(p_tiers), 0) = 0 OR COALESCE(cardinality(p_steps), 0) = 0 THEN
      RAISE EXCEPTION 'A worker needs an id, a tier and a step.' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    DELETE FROM "runner_v1"."workers" WHERE "heartbeatAt" < now() - interval '1 day' AND "workerId" <> p_worker_id;
    INSERT INTO "runner_v1"."workers" ("workerId", "tiers", "steps", "runnerVersion", "runnerInstanceId")
    VALUES (p_worker_id, p_tiers::public.run_priority_tier_enum[], (SELECT jsonb_object_agg(s, true) FROM unnest(p_steps) s WHERE s IS NOT NULL), p_runner_version, p_runner_instance_id)
    ON CONFLICT ("workerId") DO UPDATE SET "tiers" = EXCLUDED."tiers", "steps" = EXCLUDED."steps", "heartbeatAt" = now(), "runnerVersion" = EXCLUDED."runnerVersion", "runnerInstanceId" = EXCLUDED."runnerInstanceId";
  END $$;
CREATE FUNCTION runner_v1.reset_for_retry(p_flow_run_id uuid, p_nonce uuid, p_seed_outputs jsonb, p_retry_after_ms bigint, p_kept_compute_ms bigint) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  DECLARE v_attempt int;
  BEGIN
    UPDATE "public"."flow_runs" r
       SET "status" = 'QUEUED', "attempt" = r."attempt" + 1, "rescueAttempt" = 0, "startedAt" = NULL, "finishedAt" = NULL, "error" = NULL,
           "enqueueNonce" = gen_random_uuid(), "keptComputeMs" = NULLIF(greatest(p_kept_compute_ms, 0), 0), "seedOutputs" = COALESCE(p_seed_outputs, r."seedOutputs"), "updatedDate" = now(),
           "retryAvailableAt" = CASE WHEN p_retry_after_ms > 0 THEN clock_timestamp() + p_retry_after_ms * interval '1 millisecond' END
     WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."enqueueNonce" = p_nonce::text AND r."cancelRequestedAt" IS NULL
    RETURNING r."attempt" INTO v_attempt;
    RETURN v_attempt;
  END $$;
CREATE FUNCTION runner_v1.revalidate_and_fail(p_flow_run_id uuid, p_stale_after_s integer) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  DECLARE v_ended jsonb;
  BEGIN
    UPDATE "public"."flow_runs" r
       SET "status" = 'FAILED', "finishedAt" = clock_timestamp(), "updatedDate" = now(),
           "error" = jsonb_build_object('type', 'worker_lost', 'message', format('The worker that ran this run ended before the run was finished (no sign of life for %s seconds). A common cause is a run that needs more memory than its worker has.', p_stale_after_s))
     WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND (r."heartbeatAt" < now() - make_interval(secs => p_stale_after_s) OR (r."heartbeatAt" IS NULL AND COALESCE(r."startedAt", r."enqueuedAt") < now() - make_interval(secs => p_stale_after_s)))
    RETURNING jsonb_build_object('organizationId', r."organizationId", 'flowId', r."flowId", 'finishedAt', r."finishedAt", 'error', r."error",
                                 'flowName', (SELECT f."name" FROM "public"."flows" f WHERE f."flowId" = r."flowId")) INTO v_ended;
    RETURN v_ended;
  END $$;
CREATE FUNCTION runner_v1.revalidate_and_retry(p_flow_run_id uuid, p_stale_after_s integer) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  BEGIN
    UPDATE "public"."flow_runs" r
       SET "status" = 'QUEUED', "attempt" = r."attempt" + 1, "rescueAttempt" = 0, "startedAt" = NULL, "finishedAt" = NULL, "error" = NULL,
           "enqueueNonce" = gen_random_uuid(), "retryAvailableAt" = NULL, "unwrittenNonce" = NULL, "updatedDate" = now()
     WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND (r."heartbeatAt" < now() - make_interval(secs => p_stale_after_s) OR (r."heartbeatAt" IS NULL AND COALESCE(r."startedAt", r."enqueuedAt") < now() - make_interval(secs => p_stale_after_s))) AND r."unwrittenNonce" = r."enqueueNonce";
    IF FOUND THEN
      RETURN 'retried';
    END IF;
    PERFORM FROM "public"."flow_runs" r WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND (r."heartbeatAt" < now() - make_interval(secs => p_stale_after_s) OR (r."heartbeatAt" IS NULL AND COALESCE(r."startedAt", r."enqueuedAt") < now() - make_interval(secs => p_stale_after_s)));
    RETURN CASE WHEN FOUND THEN 'may-have-written' ELSE 'not-lost' END;
  END $$;
CREATE FUNCTION runner_v1.startable_run(p_organization_id uuid, p_tier public.run_priority_tier_enum, p_active boolean, p_steps jsonb) RETURNS TABLE("flowRunId" uuid, "enqueuedAt" timestamp with time zone)
    LANGUAGE plpgsql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  DECLARE
    v_seen int := 0;
    r record;
  BEGIN
    -- Nearly always it is the first one.
    IF p_active THEN
      FOR r IN
        SELECT q."flowRunId", q."enqueuedAt", q."flowId", q."stepSetId"
          FROM "public"."flow_runs" q
         WHERE q."status" = 'QUEUED' AND q."executionTargetAgentId" IS NULL AND q."stepSetId" IS NOT NULL AND q."priorityTier" = p_tier AND q."organizationId" = p_organization_id AND COALESCE(q."retryAvailableAt", q."enqueuedAt") <= now()
         ORDER BY COALESCE(q."retryAvailableAt", q."enqueuedAt") LIMIT 10
      LOOP
        v_seen := v_seen + 1;
        IF EXISTS (SELECT FROM "runner_v1"."step_sets" s WHERE s."stepSetId" = r."stepSetId" AND p_steps ?& s."steps")
           AND NOT EXISTS (SELECT FROM "public"."flows" f WHERE f."flowId" = r."flowId" AND f."deletedDate" IS NOT NULL) THEN
          RETURN QUERY SELECT r."flowRunId", r."enqueuedAt";
          RETURN;
        END IF;
      END LOOP;
      IF v_seen < 10 THEN
        RETURN;
      END IF;
    END IF;
    -- Then not run by run: there may be 100,000 of a flow that this worker can't start.
    RETURN QUERY
      WITH RECURSIVE "groups" AS (
        SELECT b."begun", '00000000-0000-0000-0000-000000000000'::uuid AS "flowId", '00000000-0000-0000-0000-000000000000'::uuid AS "stepSetId"
          FROM (SELECT true AS "begun" UNION ALL SELECT false WHERE p_active) b
        UNION ALL
        SELECT p."begun", n."flowId", n."stepSetId"
          FROM "groups" p
         CROSS JOIN LATERAL (
           -- All columns in the comparison and in the order: so no other index will do (see claim_next_run).
           SELECT q."priorityTier", q."organizationId", q."attempt" > 1 AS "begun", q."flowId", q."stepSetId" FROM "public"."flow_runs" q
            WHERE q."status" = 'QUEUED' AND q."executionTargetAgentId" IS NULL AND q."stepSetId" IS NOT NULL AND (q."priorityTier", q."organizationId", q."attempt" > 1, q."flowId", q."stepSetId") > (p_tier, p_organization_id, p."begun", p."flowId", p."stepSetId")
            ORDER BY 1, 2, 3, 4, 5 LIMIT 1) n
         WHERE n."priorityTier" = p_tier AND n."organizationId" = p_organization_id AND n."begun" = p."begun"
      )
      SELECT o."flowRunId", o."enqueuedAt"
        FROM "groups" g
        JOIN "runner_v1"."step_sets" s ON s."stepSetId" = g."stepSetId" AND p_steps ?& s."steps"
       CROSS JOIN LATERAL (
         SELECT q."flowRunId", q."enqueuedAt", COALESCE(q."retryAvailableAt", q."enqueuedAt") AS "due" FROM "public"."flow_runs" q
          WHERE q."status" = 'QUEUED' AND q."executionTargetAgentId" IS NULL AND q."stepSetId" IS NOT NULL AND q."priorityTier" = p_tier AND q."organizationId" = p_organization_id AND (q."attempt" > 1) = g."begun"
            AND q."flowId" = g."flowId" AND q."stepSetId" = g."stepSetId" AND COALESCE(q."retryAvailableAt", q."enqueuedAt") <= now()
          ORDER BY COALESCE(q."retryAvailableAt", q."enqueuedAt") LIMIT 1) o
       WHERE NOT EXISTS (SELECT FROM "public"."flows" f WHERE f."flowId" = g."flowId" AND f."deletedDate" IS NOT NULL)
       ORDER BY o."due" LIMIT 1;
  END $$;
CREATE FUNCTION runner_v1.step_set(p_steps text[]) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  DECLARE
    v_steps text[] := ARRAY(SELECT DISTINCT s COLLATE "C" FROM unnest(p_steps) s WHERE s IS NOT NULL ORDER BY 1);
    v_id uuid := md5(to_jsonb(v_steps)::text)::uuid;
  BEGIN
    INSERT INTO "runner_v1"."step_sets" VALUES (v_id, v_steps) ON CONFLICT DO NOTHING;
    RETURN v_id;
  END $$;
CREATE FUNCTION runner_v1.times_lost(p_flow_run_id uuid, p_nonce uuid) RETURNS integer
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
    SELECT COALESCE(jsonb_array_length(jsonb_path_query_array(r."computeAttempts", '$[*] ? (@.lost == true)')), 0) FROM "public"."flow_runs" r WHERE r."flowRunId" = p_flow_run_id AND r."status" = 'RUNNING' AND r."executionTargetAgentId" IS NULL AND r."enqueueNonce" = p_nonce::text
  $_$;
SET default_tablespace = '';
SET default_table_access_method = heap;
CREATE TABLE public.agent_secret_deliveries (
    "flowRunId" uuid NOT NULL,
    nonce text NOT NULL,
    attempt integer NOT NULL,
    "agentId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    "connectorInstanceId" uuid,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.agents (
    "agentId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    name text NOT NULL,
    description text,
    status public.agent_status_enum NOT NULL,
    "registrationTokenHash" text,
    "registrationTokenExpiresAt" timestamp with time zone,
    "sessionTokenHash" text,
    "lastConnectedAt" timestamp with time zone,
    "lastConnectedFromIp" inet,
    "lastDisconnectedAt" timestamp with time zone,
    "runsMaxConcurrent" integer DEFAULT 5 NOT NULL,
    "egressIpAllowlist" inet[],
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "modifiedByUserId" uuid,
    "tokenLookupKey" text,
    "publicKey" text,
    "publicKeyEnrolledAt" timestamp with time zone,
    "enrolmentCodeHash" text,
    "enrolmentCodeExpiresAt" timestamp with time zone,
    "registrationBringsKey" boolean DEFAULT false NOT NULL
);
CREATE TABLE public.alerts (
    "alertId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    kind public.alerts_kind_enum NOT NULL,
    severity public.alerts_severity_enum NOT NULL,
    title text NOT NULL,
    body text,
    source public.alerts_source_enum NOT NULL,
    "sourceId" text,
    impact jsonb DEFAULT '{}'::jsonb NOT NULL,
    "ackBy" uuid,
    "ackAt" timestamp with time zone,
    "resolvedAt" timestamp with time zone,
    "relatedAlertId" uuid,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "modifiedByUserId" uuid,
    CONSTRAINT "CHK_21fe3f9f6d442c6d4e7e6b0163" CHECK ((("relatedAlertId" IS NULL) OR (kind = ANY (ARRAY['RUN_RECOVERED'::public.alerts_kind_enum, 'AUTH_RECOVERED'::public.alerts_kind_enum])))),
    CONSTRAINT "CHK_ee1cf4b24c8725c629c1fcb99c" CHECK ((("ackAt" IS NULL) OR ("ackBy" IS NOT NULL)))
);
CREATE TABLE public.assist_conversations (
    id uuid DEFAULT public.uuid_generate_v4() NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowId" uuid,
    "createdByUserId" uuid NOT NULL,
    greeted boolean DEFAULT false NOT NULL,
    archived boolean DEFAULT false NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL,
    summary text,
    "summarizedThroughMessageId" uuid,
    "summaryUpdatedAt" timestamp with time zone,
    kind character varying DEFAULT 'FLOW'::character varying NOT NULL,
    "ownerUserId" uuid,
    title character varying,
    "deletedAt" timestamp with time zone
);
CREATE TABLE public.assist_messages (
    id uuid DEFAULT public.uuid_generate_v4() NOT NULL,
    "conversationId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    role public.assist_message_role NOT NULL,
    blocks jsonb NOT NULL,
    "inputTokens" integer,
    "outputTokens" integer,
    "costUsd" numeric(12,6),
    "modelId" text,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "cacheCreationTokens" integer,
    "cacheReadTokens" integer
);
CREATE TABLE public.assist_org_configs (
    "organizationId" uuid NOT NULL,
    provider public.assist_provider_enum NOT NULL,
    "modelId" text NOT NULL,
    "apiKeySecretRefId" uuid,
    "updatedByUserId" uuid,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "baseUrl" text,
    "autonomyMaxSelfDrivenRuns" integer,
    "autonomyMaxLoopWallClockMs" integer
);
CREATE TABLE public.assist_platform_configs (
    "assistPlatformConfigId" uuid DEFAULT uuidv7() NOT NULL,
    provider public.assist_provider_enum NOT NULL,
    "modelId" text NOT NULL,
    "apiKeyVaultPath" text,
    "updatedByUserId" uuid,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "baseUrl" text
);
CREATE TABLE public.assist_turn_leases (
    "organizationId" uuid NOT NULL,
    "subjectId" uuid NOT NULL,
    holder uuid NOT NULL,
    "expiresAt" timestamp with time zone NOT NULL
);
CREATE TABLE public.assist_undo_snapshots (
    "conversationId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowId" uuid NOT NULL,
    "messageId" uuid NOT NULL,
    "preGraph" jsonb NOT NULL,
    "postGraphHash" text NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.assist_user_configs (
    id uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "userId" uuid NOT NULL,
    provider public.assist_provider_enum NOT NULL,
    "modelId" text NOT NULL,
    "apiKeySecretRefId" uuid,
    "baseUrl" text,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.billing_event_deliveries (
    id uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "eventKey" text NOT NULL,
    "recipientKey" text NOT NULL,
    "claimedAt" timestamp with time zone NOT NULL,
    "deliveryCount" integer DEFAULT 1 NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.categories (
    "categoryId" uuid DEFAULT uuidv7() NOT NULL,
    name character varying(64) NOT NULL,
    icon character varying(64) NOT NULL,
    color character varying(16) NOT NULL,
    description text,
    "createdBy" uuid,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.component_ai_metadata (
    "componentId" text NOT NULL,
    "aiSummary" text,
    "aiSystemPromptNotes" text,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.component_integration_minutes (
    "componentName" text NOT NULL,
    "minutesLow" integer NOT NULL,
    "minutesHigh" integer NOT NULL,
    "updatedByUserId" uuid,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.connector_instance_usages (
    "connectorInstanceUsageId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "connectorInstanceId" uuid NOT NULL,
    "flowId" uuid NOT NULL,
    "flowVersionId" uuid NOT NULL,
    "vertexId" text NOT NULL,
    "vertexName" text NOT NULL,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "deletedDate" timestamp with time zone,
    "modifiedByUserId" uuid
);
CREATE TABLE public.connector_instances (
    "connectorInstanceId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "connectorId" uuid NOT NULL,
    name text NOT NULL,
    "secretRefId" uuid,
    enabled boolean DEFAULT true NOT NULL,
    "lastUsedAt" timestamp with time zone,
    metadata jsonb,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "modifiedByUserId" uuid,
    "authType" public.connectors_authtype_enum,
    environment public.connector_instances_environment_enum DEFAULT 'PRODUCTION'::public.connector_instances_environment_enum NOT NULL,
    "lastTestStatus" public.connector_instances_lastteststatus_enum,
    "lastTestedAt" timestamp with time zone
);
CREATE TABLE public.connector_oauth_apps (
    "connectorOauthAppId" uuid DEFAULT uuidv7() NOT NULL,
    vendor text NOT NULL,
    "credentialsVaultPath" text,
    "redirectUri" text,
    config jsonb,
    enabled boolean DEFAULT true NOT NULL,
    "updatedByUserId" uuid,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.connector_rate_limits (
    "connectorRateLimitId" uuid DEFAULT public.uuid_generate_v4() NOT NULL,
    "connectorId" uuid NOT NULL,
    vendor text NOT NULL,
    "limitName" text NOT NULL,
    "maxRequests" integer NOT NULL,
    "windowSeconds" integer NOT NULL,
    "alertThresholdPct" integer DEFAULT 80 NOT NULL,
    notes text,
    "organizationId" uuid,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    CONSTRAINT "CHK_connector_rate_limits_threshold" CHECK ((("alertThresholdPct" >= 1) AND ("alertThresholdPct" <= 99)))
);
CREATE TABLE public.connectors (
    "connectorId" uuid DEFAULT uuidv7() NOT NULL,
    vendor text NOT NULL,
    "displayName" text NOT NULL,
    category public.connectors_category_enum NOT NULL,
    icon text,
    "authType" public.connectors_authtype_enum NOT NULL,
    "docsUrl" text,
    status public.connectors_status_enum DEFAULT 'GA'::public.connectors_status_enum NOT NULL,
    "deprecationNote" text,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "modifiedByUserId" uuid,
    "allowedAuthTypes" text[] NOT NULL
);
CREATE TABLE public.consent_acknowledgements (
    "ackId" uuid DEFAULT uuidv7() NOT NULL,
    "noticeId" uuid NOT NULL,
    "noticeVersion" integer NOT NULL,
    "organizationId" uuid NOT NULL,
    "userId" uuid,
    "ackedByUserId" uuid NOT NULL,
    "ackedByRole" character varying(32) NOT NULL,
    frequency public.consent_frequency_enum NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.consent_notices (
    "noticeId" uuid DEFAULT uuidv7() NOT NULL,
    key character varying(128) NOT NULL,
    title character varying(255) NOT NULL,
    body text NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    "gateType" public.consent_gate_type_enum NOT NULL,
    "featureKey" public.consent_feature_key_enum,
    "ackMode" public.consent_ack_mode_enum NOT NULL,
    "minAckRole" character varying(32),
    "targetRoles" jsonb DEFAULT '[]'::jsonb NOT NULL,
    frequency public.consent_frequency_enum NOT NULL,
    "everyTimeTtlHours" integer DEFAULT 24 NOT NULL,
    status public.consent_notice_status_enum DEFAULT 'DRAFT'::public.consent_notice_status_enum NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_consent_notice_every_time_feature CHECK ((NOT ((frequency = 'EVERY_TIME'::public.consent_frequency_enum) AND ("gateType" = 'APP_WIDE'::public.consent_gate_type_enum)))),
    CONSTRAINT ck_consent_notice_feature_coherence CHECK (((("gateType" = 'FEATURE'::public.consent_gate_type_enum) AND ("featureKey" IS NOT NULL)) OR (("gateType" = 'APP_WIDE'::public.consent_gate_type_enum) AND ("featureKey" IS NULL)))),
    CONSTRAINT ck_consent_notice_org_min_role CHECK (((("ackMode" = 'ORG'::public.consent_ack_mode_enum) AND ("minAckRole" IS NOT NULL)) OR (("ackMode" = 'PER_USER'::public.consent_ack_mode_enum) AND ("minAckRole" IS NULL))))
);
CREATE TABLE public.conversation_messages (
    "conversationMessageId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "conversationId" uuid NOT NULL,
    "flowRunId" uuid,
    seq integer NOT NULL,
    role public.conversation_role_enum NOT NULL,
    "senderName" text,
    "senderPrincipalId" text,
    "senderPrincipalType" public.principal_type_enum,
    text text NOT NULL,
    "contentBlocks" jsonb,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.conversations (
    "conversationId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowId" uuid NOT NULL,
    "sessionId" text NOT NULL,
    "channelKind" public.channel_kind_enum NOT NULL,
    "channelRef" jsonb DEFAULT '{}'::jsonb NOT NULL,
    summary text,
    "summarizedThroughSeq" integer DEFAULT 0 NOT NULL,
    "lastMessageAt" timestamp with time zone,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.credit_limit_states (
    "organizationId" uuid NOT NULL,
    limited boolean NOT NULL,
    "changedAt" timestamp with time zone NOT NULL
);
CREATE TABLE public.dropped_llm_usage_records (
    id uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowRunId" uuid NOT NULL,
    "vertexId" text NOT NULL,
    "componentType" text,
    "dropSeq" integer,
    reason text NOT NULL,
    "inputTokens" integer NOT NULL,
    "outputTokens" integer NOT NULL,
    "cacheCreationTokens" integer DEFAULT 0 NOT NULL,
    "cacheReadTokens" integer DEFAULT 0 NOT NULL,
    "durationSec" numeric,
    "characterCount" integer,
    "occurredAt" timestamp with time zone NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    source text DEFAULT 'RUNNER_DROP'::text NOT NULL,
    "idempotencyKey" text,
    "submissionBody" jsonb,
    "resolvedAt" timestamp with time zone,
    "resolvedUsageEventId" text
);
CREATE TABLE public.flow_dependency_edges (
    "flowDependencyEdgeId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "sourceType" public.flow_dependency_edges_sourcetype_enum NOT NULL,
    "sourceId" uuid NOT NULL,
    "sourceFlowVersionId" uuid NOT NULL,
    "targetType" public.flow_dependency_edges_targettype_enum NOT NULL,
    "targetId" uuid NOT NULL,
    "edgeKind" public.flow_dependency_edges_edgekind_enum NOT NULL,
    "sourceVertexId" text,
    "sourceLocation" jsonb NOT NULL,
    "computedAt" timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);
CREATE TABLE public.flow_diagnoses (
    "diagnosisId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowId" uuid NOT NULL,
    "flowRunId" uuid NOT NULL,
    "flowVersionId" uuid,
    "errorSignature" text NOT NULL,
    status public.flow_diagnosis_status_enum DEFAULT 'PENDING'::public.flow_diagnosis_status_enum NOT NULL,
    "failReason" text,
    summary text,
    markdown text,
    model text,
    "inputTokens" bigint,
    "outputTokens" bigint,
    "costUsd" numeric(12,6),
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.flow_run_vertex_results (
    "flowRunVertexResultId" uuid DEFAULT uuidv7() CONSTRAINT "flow_run_vertex_results_flowRunVertexResultId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "flow_run_vertex_results_organizationId_not_null1" NOT NULL,
    "flowRunId" uuid CONSTRAINT "flow_run_vertex_results_flowRunId_not_null1" NOT NULL,
    "vertexId" text CONSTRAINT "flow_run_vertex_results_vertexId_not_null1" NOT NULL,
    "loopVertexId" text,
    "iterationIndex" integer,
    "iterationTotal" integer,
    "componentId" text CONSTRAINT "flow_run_vertex_results_componentId_not_null1" NOT NULL,
    vendor text,
    status public.vertex_result_status_enum CONSTRAINT flow_run_vertex_results_status_not_null1 NOT NULL,
    "startedAt" timestamp with time zone,
    "finishedAt" timestamp with time zone,
    "inputSummary" jsonb,
    "outputSummary" jsonb,
    "inputPayload" jsonb,
    "outputPayload" jsonb,
    "payloadPurgedAt" timestamp with time zone,
    error jsonb,
    "skipReason" text,
    "reusedFromRunId" uuid,
    "eventSeq" bigint CONSTRAINT "flow_run_vertex_results_eventSeq_not_null1" NOT NULL,
    "inputTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_inputTokens_not_null1" NOT NULL,
    "outputTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_outputTokens_not_null1" NOT NULL,
    "cacheCreationTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_cacheCreationTokens_not_null1" NOT NULL,
    "cacheReadTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_cacheReadTokens_not_null1" NOT NULL,
    "costMicros" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_costMicros_not_null1" NOT NULL,
    "usageEventId" uuid,
    "modelSlug" text,
    "providerSlug" text,
    "usageOccurredAt" timestamp with time zone,
    "appliedEventSeqs" bigint[] DEFAULT '{}'::bigint[] CONSTRAINT "flow_run_vertex_results_appliedEventSeqs_not_null1" NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_createdAt_not_null1" NOT NULL,
    "updatedAt" timestamp with time zone,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "componentVersion" integer,
    "providerSource" text,
    "parkedEventSeqs" bigint[] DEFAULT '{}'::bigint[] NOT NULL,
    "tierKey" text,
    "tierVersion" text,
    "loopIterationPath" text,
    "recordCount" integer DEFAULT 0 NOT NULL,
    "durationMs" bigint GENERATED ALWAYS AS (((EXTRACT(epoch FROM ("finishedAt" - "startedAt")) * (1000)::numeric))::bigint) STORED,
    "unpricedCallCount" integer DEFAULT 0 NOT NULL
)
PARTITION BY RANGE ("createdAt");
CREATE TABLE public.flow_run_vertex_results_default (
    "flowRunVertexResultId" uuid DEFAULT uuidv7() CONSTRAINT "flow_run_vertex_results_flowRunVertexResultId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "flow_run_vertex_results_organizationId_not_null1" NOT NULL,
    "flowRunId" uuid CONSTRAINT "flow_run_vertex_results_flowRunId_not_null1" NOT NULL,
    "vertexId" text CONSTRAINT "flow_run_vertex_results_vertexId_not_null1" NOT NULL,
    "loopVertexId" text,
    "iterationIndex" integer,
    "iterationTotal" integer,
    "componentId" text CONSTRAINT "flow_run_vertex_results_componentId_not_null1" NOT NULL,
    vendor text,
    status public.vertex_result_status_enum CONSTRAINT flow_run_vertex_results_status_not_null1 NOT NULL,
    "startedAt" timestamp with time zone,
    "finishedAt" timestamp with time zone,
    "inputSummary" jsonb,
    "outputSummary" jsonb,
    "inputPayload" jsonb,
    "outputPayload" jsonb,
    "payloadPurgedAt" timestamp with time zone,
    error jsonb,
    "skipReason" text,
    "reusedFromRunId" uuid,
    "eventSeq" bigint CONSTRAINT "flow_run_vertex_results_eventSeq_not_null1" NOT NULL,
    "inputTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_inputTokens_not_null1" NOT NULL,
    "outputTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_outputTokens_not_null1" NOT NULL,
    "cacheCreationTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_cacheCreationTokens_not_null1" NOT NULL,
    "cacheReadTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_cacheReadTokens_not_null1" NOT NULL,
    "costMicros" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_costMicros_not_null1" NOT NULL,
    "usageEventId" uuid,
    "modelSlug" text,
    "providerSlug" text,
    "usageOccurredAt" timestamp with time zone,
    "appliedEventSeqs" bigint[] DEFAULT '{}'::bigint[] CONSTRAINT "flow_run_vertex_results_appliedEventSeqs_not_null1" NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_createdAt_not_null1" NOT NULL,
    "updatedAt" timestamp with time zone,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "componentVersion" integer,
    "providerSource" text,
    "parkedEventSeqs" bigint[] DEFAULT '{}'::bigint[] CONSTRAINT "flow_run_vertex_results_parkedEventSeqs_not_null" NOT NULL,
    "tierKey" text,
    "tierVersion" text,
    "loopIterationPath" text,
    "recordCount" integer DEFAULT 0 CONSTRAINT "flow_run_vertex_results_recordCount_not_null" NOT NULL,
    "durationMs" bigint GENERATED ALWAYS AS (((EXTRACT(epoch FROM ("finishedAt" - "startedAt")) * (1000)::numeric))::bigint) STORED,
    "unpricedCallCount" integer DEFAULT 0 CONSTRAINT "flow_run_vertex_results_unpricedCallCount_not_null" NOT NULL
);
CREATE TABLE public.flow_run_vertex_results_y2026m12 (
    "flowRunVertexResultId" uuid DEFAULT uuidv7() CONSTRAINT "flow_run_vertex_results_flowRunVertexResultId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "flow_run_vertex_results_organizationId_not_null1" NOT NULL,
    "flowRunId" uuid CONSTRAINT "flow_run_vertex_results_flowRunId_not_null1" NOT NULL,
    "vertexId" text CONSTRAINT "flow_run_vertex_results_vertexId_not_null1" NOT NULL,
    "loopVertexId" text,
    "iterationIndex" integer,
    "iterationTotal" integer,
    "componentId" text CONSTRAINT "flow_run_vertex_results_componentId_not_null1" NOT NULL,
    vendor text,
    status public.vertex_result_status_enum CONSTRAINT flow_run_vertex_results_status_not_null1 NOT NULL,
    "startedAt" timestamp with time zone,
    "finishedAt" timestamp with time zone,
    "inputSummary" jsonb,
    "outputSummary" jsonb,
    "inputPayload" jsonb,
    "outputPayload" jsonb,
    "payloadPurgedAt" timestamp with time zone,
    error jsonb,
    "skipReason" text,
    "reusedFromRunId" uuid,
    "eventSeq" bigint CONSTRAINT "flow_run_vertex_results_eventSeq_not_null1" NOT NULL,
    "inputTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_inputTokens_not_null1" NOT NULL,
    "outputTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_outputTokens_not_null1" NOT NULL,
    "cacheCreationTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_cacheCreationTokens_not_null1" NOT NULL,
    "cacheReadTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_cacheReadTokens_not_null1" NOT NULL,
    "costMicros" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_costMicros_not_null1" NOT NULL,
    "usageEventId" uuid,
    "modelSlug" text,
    "providerSlug" text,
    "usageOccurredAt" timestamp with time zone,
    "appliedEventSeqs" bigint[] DEFAULT '{}'::bigint[] CONSTRAINT "flow_run_vertex_results_appliedEventSeqs_not_null1" NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_createdAt_not_null1" NOT NULL,
    "updatedAt" timestamp with time zone,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "componentVersion" integer,
    "providerSource" text,
    "parkedEventSeqs" bigint[] DEFAULT '{}'::bigint[] CONSTRAINT "flow_run_vertex_results_parkedEventSeqs_not_null" NOT NULL,
    "tierKey" text,
    "tierVersion" text,
    "loopIterationPath" text,
    "recordCount" integer DEFAULT 0 CONSTRAINT "flow_run_vertex_results_recordCount_not_null" NOT NULL,
    "durationMs" bigint GENERATED ALWAYS AS (((EXTRACT(epoch FROM ("finishedAt" - "startedAt")) * (1000)::numeric))::bigint) STORED,
    "unpricedCallCount" integer DEFAULT 0 CONSTRAINT "flow_run_vertex_results_unpricedCallCount_not_null" NOT NULL
);
CREATE TABLE public.flow_run_vertex_results_y2027m01 (
    "flowRunVertexResultId" uuid DEFAULT uuidv7() CONSTRAINT "flow_run_vertex_results_flowRunVertexResultId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "flow_run_vertex_results_organizationId_not_null1" NOT NULL,
    "flowRunId" uuid CONSTRAINT "flow_run_vertex_results_flowRunId_not_null1" NOT NULL,
    "vertexId" text CONSTRAINT "flow_run_vertex_results_vertexId_not_null1" NOT NULL,
    "loopVertexId" text,
    "iterationIndex" integer,
    "iterationTotal" integer,
    "componentId" text CONSTRAINT "flow_run_vertex_results_componentId_not_null1" NOT NULL,
    vendor text,
    status public.vertex_result_status_enum CONSTRAINT flow_run_vertex_results_status_not_null1 NOT NULL,
    "startedAt" timestamp with time zone,
    "finishedAt" timestamp with time zone,
    "inputSummary" jsonb,
    "outputSummary" jsonb,
    "inputPayload" jsonb,
    "outputPayload" jsonb,
    "payloadPurgedAt" timestamp with time zone,
    error jsonb,
    "skipReason" text,
    "reusedFromRunId" uuid,
    "eventSeq" bigint CONSTRAINT "flow_run_vertex_results_eventSeq_not_null1" NOT NULL,
    "inputTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_inputTokens_not_null1" NOT NULL,
    "outputTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_outputTokens_not_null1" NOT NULL,
    "cacheCreationTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_cacheCreationTokens_not_null1" NOT NULL,
    "cacheReadTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_cacheReadTokens_not_null1" NOT NULL,
    "costMicros" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_costMicros_not_null1" NOT NULL,
    "usageEventId" uuid,
    "modelSlug" text,
    "providerSlug" text,
    "usageOccurredAt" timestamp with time zone,
    "appliedEventSeqs" bigint[] DEFAULT '{}'::bigint[] CONSTRAINT "flow_run_vertex_results_appliedEventSeqs_not_null1" NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_createdAt_not_null1" NOT NULL,
    "updatedAt" timestamp with time zone,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "componentVersion" integer,
    "providerSource" text,
    "parkedEventSeqs" bigint[] DEFAULT '{}'::bigint[] CONSTRAINT "flow_run_vertex_results_parkedEventSeqs_not_null" NOT NULL,
    "tierKey" text,
    "tierVersion" text,
    "loopIterationPath" text,
    "recordCount" integer DEFAULT 0 CONSTRAINT "flow_run_vertex_results_recordCount_not_null" NOT NULL,
    "durationMs" bigint GENERATED ALWAYS AS (((EXTRACT(epoch FROM ("finishedAt" - "startedAt")) * (1000)::numeric))::bigint) STORED,
    "unpricedCallCount" integer DEFAULT 0 CONSTRAINT "flow_run_vertex_results_unpricedCallCount_not_null" NOT NULL
);
CREATE TABLE public.flow_run_vertex_results_y2027m02 (
    "flowRunVertexResultId" uuid DEFAULT uuidv7() CONSTRAINT "flow_run_vertex_results_flowRunVertexResultId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "flow_run_vertex_results_organizationId_not_null1" NOT NULL,
    "flowRunId" uuid CONSTRAINT "flow_run_vertex_results_flowRunId_not_null1" NOT NULL,
    "vertexId" text CONSTRAINT "flow_run_vertex_results_vertexId_not_null1" NOT NULL,
    "loopVertexId" text,
    "iterationIndex" integer,
    "iterationTotal" integer,
    "componentId" text CONSTRAINT "flow_run_vertex_results_componentId_not_null1" NOT NULL,
    vendor text,
    status public.vertex_result_status_enum CONSTRAINT flow_run_vertex_results_status_not_null1 NOT NULL,
    "startedAt" timestamp with time zone,
    "finishedAt" timestamp with time zone,
    "inputSummary" jsonb,
    "outputSummary" jsonb,
    "inputPayload" jsonb,
    "outputPayload" jsonb,
    "payloadPurgedAt" timestamp with time zone,
    error jsonb,
    "skipReason" text,
    "reusedFromRunId" uuid,
    "eventSeq" bigint CONSTRAINT "flow_run_vertex_results_eventSeq_not_null1" NOT NULL,
    "inputTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_inputTokens_not_null1" NOT NULL,
    "outputTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_outputTokens_not_null1" NOT NULL,
    "cacheCreationTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_cacheCreationTokens_not_null1" NOT NULL,
    "cacheReadTokens" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_cacheReadTokens_not_null1" NOT NULL,
    "costMicros" bigint DEFAULT 0 CONSTRAINT "flow_run_vertex_results_costMicros_not_null1" NOT NULL,
    "usageEventId" uuid,
    "modelSlug" text,
    "providerSlug" text,
    "usageOccurredAt" timestamp with time zone,
    "appliedEventSeqs" bigint[] DEFAULT '{}'::bigint[] CONSTRAINT "flow_run_vertex_results_appliedEventSeqs_not_null1" NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_createdAt_not_null1" NOT NULL,
    "updatedAt" timestamp with time zone,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_run_vertex_results_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "componentVersion" integer,
    "providerSource" text,
    "parkedEventSeqs" bigint[] DEFAULT '{}'::bigint[] CONSTRAINT "flow_run_vertex_results_parkedEventSeqs_not_null" NOT NULL,
    "tierKey" text,
    "tierVersion" text,
    "loopIterationPath" text,
    "recordCount" integer DEFAULT 0 CONSTRAINT "flow_run_vertex_results_recordCount_not_null" NOT NULL,
    "durationMs" bigint GENERATED ALWAYS AS (((EXTRACT(epoch FROM ("finishedAt" - "startedAt")) * (1000)::numeric))::bigint) STORED,
    "unpricedCallCount" integer DEFAULT 0 CONSTRAINT "flow_run_vertex_results_unpricedCallCount_not_null" NOT NULL
);
CREATE TABLE public.flow_runs (
    "flowRunId" uuid DEFAULT uuidv7() CONSTRAINT "flow_runs_flowRunId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "flow_runs_organizationId_not_null1" NOT NULL,
    "flowId" uuid CONSTRAINT "flow_runs_flowId_not_null1" NOT NULL,
    "parentFlowRunId" uuid,
    "flowVersionId" uuid,
    "triggerId" uuid,
    status public.run_status_enum CONSTRAINT flow_runs_status_not_null1 NOT NULL,
    "triggeredBy" public.run_trigger_enum CONSTRAINT "flow_runs_triggeredBy_not_null1" NOT NULL,
    "actorUserId" uuid,
    "priorityTier" public.run_priority_tier_enum CONSTRAINT "flow_runs_priorityTier_not_null1" NOT NULL,
    kind public.flow_run_kind_enum DEFAULT 'FULL'::public.flow_run_kind_enum CONSTRAINT flow_runs_kind_not_null1 NOT NULL,
    "targetVertexId" text,
    inputs jsonb DEFAULT '{}'::jsonb CONSTRAINT flow_runs_inputs_not_null1 NOT NULL,
    "flowSnapshot" jsonb CONSTRAINT "flow_runs_flowSnapshot_not_null1" NOT NULL,
    result jsonb,
    "vertexConfigHashes" jsonb,
    "seedOutputs" jsonb,
    error jsonb,
    attempt integer DEFAULT 1 CONSTRAINT flow_runs_attempt_not_null1 NOT NULL,
    "maxRetries" integer DEFAULT 3 CONSTRAINT "flow_runs_maxRetries_not_null1" NOT NULL,
    "autoRetry" boolean DEFAULT true CONSTRAINT "flow_runs_autoRetry_not_null1" NOT NULL,
    "timeoutSeconds" integer,
    "workerId" text,
    "startedAt" timestamp with time zone,
    "finishedAt" timestamp with time zone,
    "heartbeatAt" timestamp with time zone,
    "enqueuedAt" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_enqueuedAt_not_null1" NOT NULL,
    "enqueueNonce" text,
    "rescueAttempt" smallint DEFAULT 0 NOT NULL,
    "executionTargetAgentId" uuid,
    "retryAvailableAt" timestamp with time zone,
    "totalCostMicros" bigint DEFAULT 0 CONSTRAINT "flow_runs_totalCostMicros_not_null1" NOT NULL,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "runnerVersion" text,
    "runnerInstanceId" text,
    "sessionId" text,
    "conversationId" uuid,
    "principalId" text,
    "mcpServerId" uuid,
    "rootFlowRunId" uuid,
    "computeChargedAt" timestamp with time zone,
    "unwrittenNonce" text,
    "computeAttempts" jsonb,
    "keptComputeMs" bigint,
    "wroteNonce" text,
    "unpricedCallCount" integer DEFAULT 0 NOT NULL,
    "stoppedNonce" text,
    "offloadedInputsKey" text,
    "stepSetId" uuid,
    "preparedGraph" jsonb,
    "cancelRequestedAt" timestamp with time zone,
    CONSTRAINT "CHK_flow_runs_kind_targetVertexId" CHECK ((((kind = 'FULL'::public.flow_run_kind_enum) AND ("targetVertexId" IS NULL)) OR ((kind = ANY (ARRAY['PARTIAL'::public.flow_run_kind_enum, 'SINGLE_VERTEX'::public.flow_run_kind_enum])) AND ("targetVertexId" IS NOT NULL))))
)
PARTITION BY RANGE ("enqueuedAt");
CREATE TABLE public.flow_runs_default (
    "flowRunId" uuid DEFAULT uuidv7() CONSTRAINT "flow_runs_flowRunId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "flow_runs_organizationId_not_null1" NOT NULL,
    "flowId" uuid CONSTRAINT "flow_runs_flowId_not_null1" NOT NULL,
    "parentFlowRunId" uuid,
    "flowVersionId" uuid,
    "triggerId" uuid,
    status public.run_status_enum CONSTRAINT flow_runs_status_not_null1 NOT NULL,
    "triggeredBy" public.run_trigger_enum CONSTRAINT "flow_runs_triggeredBy_not_null1" NOT NULL,
    "actorUserId" uuid,
    "priorityTier" public.run_priority_tier_enum CONSTRAINT "flow_runs_priorityTier_not_null1" NOT NULL,
    kind public.flow_run_kind_enum DEFAULT 'FULL'::public.flow_run_kind_enum CONSTRAINT flow_runs_kind_not_null1 NOT NULL,
    "targetVertexId" text,
    inputs jsonb DEFAULT '{}'::jsonb CONSTRAINT flow_runs_inputs_not_null1 NOT NULL,
    "flowSnapshot" jsonb CONSTRAINT "flow_runs_flowSnapshot_not_null1" NOT NULL,
    result jsonb,
    "vertexConfigHashes" jsonb,
    "seedOutputs" jsonb,
    error jsonb,
    attempt integer DEFAULT 1 CONSTRAINT flow_runs_attempt_not_null1 NOT NULL,
    "maxRetries" integer DEFAULT 3 CONSTRAINT "flow_runs_maxRetries_not_null1" NOT NULL,
    "autoRetry" boolean DEFAULT true CONSTRAINT "flow_runs_autoRetry_not_null1" NOT NULL,
    "timeoutSeconds" integer,
    "workerId" text,
    "startedAt" timestamp with time zone,
    "finishedAt" timestamp with time zone,
    "heartbeatAt" timestamp with time zone,
    "enqueuedAt" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_enqueuedAt_not_null1" NOT NULL,
    "enqueueNonce" text,
    "rescueAttempt" smallint DEFAULT 0 CONSTRAINT "flow_runs_rescueAttempt_not_null" NOT NULL,
    "executionTargetAgentId" uuid,
    "retryAvailableAt" timestamp with time zone,
    "totalCostMicros" bigint DEFAULT 0 CONSTRAINT "flow_runs_totalCostMicros_not_null1" NOT NULL,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "runnerVersion" text,
    "runnerInstanceId" text,
    "sessionId" text,
    "conversationId" uuid,
    "principalId" text,
    "mcpServerId" uuid,
    "rootFlowRunId" uuid,
    "computeChargedAt" timestamp with time zone,
    "unwrittenNonce" text,
    "computeAttempts" jsonb,
    "keptComputeMs" bigint,
    "wroteNonce" text,
    "unpricedCallCount" integer DEFAULT 0 CONSTRAINT "flow_runs_unpricedCallCount_not_null" NOT NULL,
    "stoppedNonce" text,
    "offloadedInputsKey" text,
    "stepSetId" uuid,
    "preparedGraph" jsonb,
    "cancelRequestedAt" timestamp with time zone,
    CONSTRAINT "CHK_flow_runs_kind_targetVertexId" CHECK ((((kind = 'FULL'::public.flow_run_kind_enum) AND ("targetVertexId" IS NULL)) OR ((kind = ANY (ARRAY['PARTIAL'::public.flow_run_kind_enum, 'SINGLE_VERTEX'::public.flow_run_kind_enum])) AND ("targetVertexId" IS NOT NULL))))
);
CREATE TABLE public.flow_runs_y2026m12 (
    "flowRunId" uuid DEFAULT uuidv7() CONSTRAINT "flow_runs_flowRunId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "flow_runs_organizationId_not_null1" NOT NULL,
    "flowId" uuid CONSTRAINT "flow_runs_flowId_not_null1" NOT NULL,
    "parentFlowRunId" uuid,
    "flowVersionId" uuid,
    "triggerId" uuid,
    status public.run_status_enum CONSTRAINT flow_runs_status_not_null1 NOT NULL,
    "triggeredBy" public.run_trigger_enum CONSTRAINT "flow_runs_triggeredBy_not_null1" NOT NULL,
    "actorUserId" uuid,
    "priorityTier" public.run_priority_tier_enum CONSTRAINT "flow_runs_priorityTier_not_null1" NOT NULL,
    kind public.flow_run_kind_enum DEFAULT 'FULL'::public.flow_run_kind_enum CONSTRAINT flow_runs_kind_not_null1 NOT NULL,
    "targetVertexId" text,
    inputs jsonb DEFAULT '{}'::jsonb CONSTRAINT flow_runs_inputs_not_null1 NOT NULL,
    "flowSnapshot" jsonb CONSTRAINT "flow_runs_flowSnapshot_not_null1" NOT NULL,
    result jsonb,
    "vertexConfigHashes" jsonb,
    "seedOutputs" jsonb,
    error jsonb,
    attempt integer DEFAULT 1 CONSTRAINT flow_runs_attempt_not_null1 NOT NULL,
    "maxRetries" integer DEFAULT 3 CONSTRAINT "flow_runs_maxRetries_not_null1" NOT NULL,
    "autoRetry" boolean DEFAULT true CONSTRAINT "flow_runs_autoRetry_not_null1" NOT NULL,
    "timeoutSeconds" integer,
    "workerId" text,
    "startedAt" timestamp with time zone,
    "finishedAt" timestamp with time zone,
    "heartbeatAt" timestamp with time zone,
    "enqueuedAt" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_enqueuedAt_not_null1" NOT NULL,
    "enqueueNonce" text,
    "rescueAttempt" smallint DEFAULT 0 CONSTRAINT "flow_runs_rescueAttempt_not_null" NOT NULL,
    "executionTargetAgentId" uuid,
    "retryAvailableAt" timestamp with time zone,
    "totalCostMicros" bigint DEFAULT 0 CONSTRAINT "flow_runs_totalCostMicros_not_null1" NOT NULL,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "runnerVersion" text,
    "runnerInstanceId" text,
    "sessionId" text,
    "conversationId" uuid,
    "principalId" text,
    "mcpServerId" uuid,
    "rootFlowRunId" uuid,
    "computeChargedAt" timestamp with time zone,
    "unwrittenNonce" text,
    "computeAttempts" jsonb,
    "keptComputeMs" bigint,
    "wroteNonce" text,
    "unpricedCallCount" integer DEFAULT 0 CONSTRAINT "flow_runs_unpricedCallCount_not_null" NOT NULL,
    "stoppedNonce" text,
    "offloadedInputsKey" text,
    "stepSetId" uuid,
    "preparedGraph" jsonb,
    "cancelRequestedAt" timestamp with time zone,
    CONSTRAINT "CHK_flow_runs_kind_targetVertexId" CHECK ((((kind = 'FULL'::public.flow_run_kind_enum) AND ("targetVertexId" IS NULL)) OR ((kind = ANY (ARRAY['PARTIAL'::public.flow_run_kind_enum, 'SINGLE_VERTEX'::public.flow_run_kind_enum])) AND ("targetVertexId" IS NOT NULL))))
);
CREATE TABLE public.flow_runs_y2027m01 (
    "flowRunId" uuid DEFAULT uuidv7() CONSTRAINT "flow_runs_flowRunId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "flow_runs_organizationId_not_null1" NOT NULL,
    "flowId" uuid CONSTRAINT "flow_runs_flowId_not_null1" NOT NULL,
    "parentFlowRunId" uuid,
    "flowVersionId" uuid,
    "triggerId" uuid,
    status public.run_status_enum CONSTRAINT flow_runs_status_not_null1 NOT NULL,
    "triggeredBy" public.run_trigger_enum CONSTRAINT "flow_runs_triggeredBy_not_null1" NOT NULL,
    "actorUserId" uuid,
    "priorityTier" public.run_priority_tier_enum CONSTRAINT "flow_runs_priorityTier_not_null1" NOT NULL,
    kind public.flow_run_kind_enum DEFAULT 'FULL'::public.flow_run_kind_enum CONSTRAINT flow_runs_kind_not_null1 NOT NULL,
    "targetVertexId" text,
    inputs jsonb DEFAULT '{}'::jsonb CONSTRAINT flow_runs_inputs_not_null1 NOT NULL,
    "flowSnapshot" jsonb CONSTRAINT "flow_runs_flowSnapshot_not_null1" NOT NULL,
    result jsonb,
    "vertexConfigHashes" jsonb,
    "seedOutputs" jsonb,
    error jsonb,
    attempt integer DEFAULT 1 CONSTRAINT flow_runs_attempt_not_null1 NOT NULL,
    "maxRetries" integer DEFAULT 3 CONSTRAINT "flow_runs_maxRetries_not_null1" NOT NULL,
    "autoRetry" boolean DEFAULT true CONSTRAINT "flow_runs_autoRetry_not_null1" NOT NULL,
    "timeoutSeconds" integer,
    "workerId" text,
    "startedAt" timestamp with time zone,
    "finishedAt" timestamp with time zone,
    "heartbeatAt" timestamp with time zone,
    "enqueuedAt" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_enqueuedAt_not_null1" NOT NULL,
    "enqueueNonce" text,
    "rescueAttempt" smallint DEFAULT 0 CONSTRAINT "flow_runs_rescueAttempt_not_null" NOT NULL,
    "executionTargetAgentId" uuid,
    "retryAvailableAt" timestamp with time zone,
    "totalCostMicros" bigint DEFAULT 0 CONSTRAINT "flow_runs_totalCostMicros_not_null1" NOT NULL,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "runnerVersion" text,
    "runnerInstanceId" text,
    "sessionId" text,
    "conversationId" uuid,
    "principalId" text,
    "mcpServerId" uuid,
    "rootFlowRunId" uuid,
    "computeChargedAt" timestamp with time zone,
    "unwrittenNonce" text,
    "computeAttempts" jsonb,
    "keptComputeMs" bigint,
    "wroteNonce" text,
    "unpricedCallCount" integer DEFAULT 0 CONSTRAINT "flow_runs_unpricedCallCount_not_null" NOT NULL,
    "stoppedNonce" text,
    "offloadedInputsKey" text,
    "stepSetId" uuid,
    "preparedGraph" jsonb,
    "cancelRequestedAt" timestamp with time zone,
    CONSTRAINT "CHK_flow_runs_kind_targetVertexId" CHECK ((((kind = 'FULL'::public.flow_run_kind_enum) AND ("targetVertexId" IS NULL)) OR ((kind = ANY (ARRAY['PARTIAL'::public.flow_run_kind_enum, 'SINGLE_VERTEX'::public.flow_run_kind_enum])) AND ("targetVertexId" IS NOT NULL))))
);
CREATE TABLE public.flow_runs_y2027m02 (
    "flowRunId" uuid DEFAULT uuidv7() CONSTRAINT "flow_runs_flowRunId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "flow_runs_organizationId_not_null1" NOT NULL,
    "flowId" uuid CONSTRAINT "flow_runs_flowId_not_null1" NOT NULL,
    "parentFlowRunId" uuid,
    "flowVersionId" uuid,
    "triggerId" uuid,
    status public.run_status_enum CONSTRAINT flow_runs_status_not_null1 NOT NULL,
    "triggeredBy" public.run_trigger_enum CONSTRAINT "flow_runs_triggeredBy_not_null1" NOT NULL,
    "actorUserId" uuid,
    "priorityTier" public.run_priority_tier_enum CONSTRAINT "flow_runs_priorityTier_not_null1" NOT NULL,
    kind public.flow_run_kind_enum DEFAULT 'FULL'::public.flow_run_kind_enum CONSTRAINT flow_runs_kind_not_null1 NOT NULL,
    "targetVertexId" text,
    inputs jsonb DEFAULT '{}'::jsonb CONSTRAINT flow_runs_inputs_not_null1 NOT NULL,
    "flowSnapshot" jsonb CONSTRAINT "flow_runs_flowSnapshot_not_null1" NOT NULL,
    result jsonb,
    "vertexConfigHashes" jsonb,
    "seedOutputs" jsonb,
    error jsonb,
    attempt integer DEFAULT 1 CONSTRAINT flow_runs_attempt_not_null1 NOT NULL,
    "maxRetries" integer DEFAULT 3 CONSTRAINT "flow_runs_maxRetries_not_null1" NOT NULL,
    "autoRetry" boolean DEFAULT true CONSTRAINT "flow_runs_autoRetry_not_null1" NOT NULL,
    "timeoutSeconds" integer,
    "workerId" text,
    "startedAt" timestamp with time zone,
    "finishedAt" timestamp with time zone,
    "heartbeatAt" timestamp with time zone,
    "enqueuedAt" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_enqueuedAt_not_null1" NOT NULL,
    "enqueueNonce" text,
    "rescueAttempt" smallint DEFAULT 0 CONSTRAINT "flow_runs_rescueAttempt_not_null" NOT NULL,
    "executionTargetAgentId" uuid,
    "retryAvailableAt" timestamp with time zone,
    "totalCostMicros" bigint DEFAULT 0 CONSTRAINT "flow_runs_totalCostMicros_not_null1" NOT NULL,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "flow_runs_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "runnerVersion" text,
    "runnerInstanceId" text,
    "sessionId" text,
    "conversationId" uuid,
    "principalId" text,
    "mcpServerId" uuid,
    "rootFlowRunId" uuid,
    "computeChargedAt" timestamp with time zone,
    "unwrittenNonce" text,
    "computeAttempts" jsonb,
    "keptComputeMs" bigint,
    "wroteNonce" text,
    "unpricedCallCount" integer DEFAULT 0 CONSTRAINT "flow_runs_unpricedCallCount_not_null" NOT NULL,
    "stoppedNonce" text,
    "offloadedInputsKey" text,
    "stepSetId" uuid,
    "preparedGraph" jsonb,
    "cancelRequestedAt" timestamp with time zone,
    CONSTRAINT "CHK_flow_runs_kind_targetVertexId" CHECK ((((kind = 'FULL'::public.flow_run_kind_enum) AND ("targetVertexId" IS NULL)) OR ((kind = ANY (ARRAY['PARTIAL'::public.flow_run_kind_enum, 'SINGLE_VERTEX'::public.flow_run_kind_enum])) AND ("targetVertexId" IS NOT NULL))))
);
CREATE TABLE public.flow_secret_bindings (
    "flowSecretBindingId" uuid DEFAULT uuidv7() NOT NULL,
    "flowId" uuid NOT NULL,
    "nodeId" text NOT NULL,
    "secretRefId" uuid NOT NULL,
    "fieldPath" text NOT NULL,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowVersionId" uuid NOT NULL
);
CREATE TABLE public.flow_todo_items (
    "flowTodoItemId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowId" uuid NOT NULL,
    text character varying(500) NOT NULL,
    kind public.flow_todo_kind_enum NOT NULL,
    "sortOrder" double precision NOT NULL,
    "completedAt" timestamp with time zone,
    "completedByUserId" uuid,
    "createdByUserId" uuid NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.flow_versions (
    "flowVersionId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowId" uuid NOT NULL,
    "versionNumber" integer NOT NULL,
    data jsonb NOT NULL,
    "publishedAt" timestamp with time zone,
    "createdByUserId" uuid NOT NULL,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    interface jsonb
);
CREATE TABLE public.flows (
    "flowId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    name character varying NOT NULL,
    "isActive" boolean DEFAULT true NOT NULL,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "basedOnTemplateId" uuid,
    description text,
    icon text,
    gradient text,
    "publishedVersionId" uuid,
    "draftVersionId" uuid,
    "isLocked" boolean DEFAULT false NOT NULL,
    "lockedByUserId" uuid,
    "lockedAt" timestamp with time zone,
    "isEphemeralTestRun" boolean DEFAULT false NOT NULL,
    "flowFailureContact" character varying(255),
    "proServiceQuoteActive" boolean DEFAULT false NOT NULL,
    "deletedByUserId" uuid,
    "webhookUrl" text,
    "webhookSecretRefId" uuid,
    "executionTargetAgentId" uuid,
    "autoDiagnoseEnabled" boolean DEFAULT false NOT NULL,
    "autoDiagnoseCooldownHours" integer DEFAULT 1 NOT NULL
);
CREATE TABLE public.impersonation_elevations (
    id uuid DEFAULT uuidv7() NOT NULL,
    "sessionId" uuid NOT NULL,
    "requestedAt" timestamp with time zone NOT NULL,
    method character varying(8) NOT NULL,
    route character varying(256) NOT NULL,
    "routeParams" jsonb,
    reason text NOT NULL,
    outcome character varying(16) NOT NULL
);
CREATE TABLE public.impersonation_sessions (
    id uuid DEFAULT uuidv7() NOT NULL,
    "adminUserId" uuid NOT NULL,
    "targetUserId" uuid NOT NULL,
    "targetOrgId" uuid NOT NULL,
    reason character varying(500) NOT NULL,
    "startedAt" timestamp with time zone NOT NULL,
    "expiresAt" timestamp with time zone NOT NULL,
    "lastActivityAt" timestamp with time zone NOT NULL,
    "endedAt" timestamp with time zone,
    "endReason" character varying(16)
);
CREATE TABLE public.mcp_server_flows (
    "mcpServerFlowId" uuid DEFAULT uuidv7() NOT NULL,
    "mcpServerId" uuid NOT NULL,
    "flowId" uuid NOT NULL,
    kind public.mcp_server_flow_kind_enum NOT NULL,
    "toolName" character varying(64),
    "toolDescription" text,
    enabled boolean DEFAULT true NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.mcp_server_tool_names (
    "mcpServerToolNameId" uuid DEFAULT uuidv7() NOT NULL,
    "mcpServerId" uuid NOT NULL,
    "flowId" uuid NOT NULL,
    "toolName" character varying(64) NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.mcp_servers (
    "mcpServerId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    name character varying(120) NOT NULL,
    slug character varying(64) NOT NULL,
    description text,
    mode public.mcp_server_mode_enum DEFAULT 'SELECTED'::public.mcp_server_mode_enum NOT NULL,
    "syncTimeoutMs" integer DEFAULT 30000 NOT NULL,
    "isEnabled" boolean DEFAULT true NOT NULL,
    "createdBy" uuid NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.migrations (
    id integer NOT NULL,
    "timestamp" bigint NOT NULL,
    name character varying NOT NULL
);
CREATE SEQUENCE public.migrations_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.migrations_id_seq OWNED BY public.migrations.id;
CREATE TABLE public.notifications (
    "notificationId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "userId" uuid NOT NULL,
    type public.notifications_type_enum NOT NULL,
    title character varying(255) NOT NULL,
    body text NOT NULL,
    data jsonb DEFAULT '{}'::jsonb NOT NULL,
    "readAt" timestamp with time zone,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.oauth_authorization_codes (
    "authorizationCodeId" uuid DEFAULT uuidv7() NOT NULL,
    "codeSha256" character varying(64) NOT NULL,
    "clientId" character varying(80) NOT NULL,
    "userId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    "mcpServerId" uuid NOT NULL,
    "codeChallenge" character varying(128) NOT NULL,
    "redirectUri" text NOT NULL,
    scopes jsonb NOT NULL,
    resource text NOT NULL,
    "expiresAt" timestamp with time zone NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.oauth_clients (
    "clientId" character varying(80) NOT NULL,
    "clientSecretHash" text,
    "clientSecretExpiresAt" timestamp with time zone,
    "clientName" character varying(255) NOT NULL,
    "redirectUris" jsonb NOT NULL,
    "grantTypes" jsonb NOT NULL,
    "tokenEndpointAuthMethod" character varying(40) NOT NULL,
    scope character varying(255) DEFAULT 'mcp'::character varying NOT NULL,
    kind public.oauth_client_kind_enum NOT NULL,
    "organizationId" uuid,
    "mcpServerId" uuid,
    "createdBy" uuid,
    "lastUsedAt" timestamp with time zone,
    "disabledAt" timestamp with time zone,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.oauth_consent_grants (
    "consentGrantId" uuid DEFAULT uuidv7() NOT NULL,
    "userId" uuid NOT NULL,
    "clientId" character varying(80) NOT NULL,
    "mcpServerId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    scopes jsonb NOT NULL,
    "grantedAt" timestamp with time zone NOT NULL,
    "revokedAt" timestamp with time zone,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.oauth_pending_authorizations (
    "pendingAuthorizationId" uuid DEFAULT uuidv7() NOT NULL,
    "ticketSha256" character varying(64) NOT NULL,
    "clientId" character varying(80) NOT NULL,
    "codeChallenge" character varying(128) NOT NULL,
    "redirectUri" text NOT NULL,
    scopes jsonb NOT NULL,
    resource text NOT NULL,
    state text,
    "organizationId" uuid NOT NULL,
    "mcpServerId" uuid NOT NULL,
    "expiresAt" timestamp with time zone NOT NULL,
    "consumedAt" timestamp with time zone,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.oauth_refresh_tokens (
    "refreshTokenId" uuid DEFAULT uuidv7() NOT NULL,
    "tokenSha256" character varying(64) NOT NULL,
    "clientId" character varying(80) NOT NULL,
    "userId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    "mcpServerId" uuid NOT NULL,
    scopes jsonb NOT NULL,
    resource text NOT NULL,
    "expiresAt" timestamp with time zone NOT NULL,
    "rotatedFromSha256" character varying(64),
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "consumedAt" timestamp with time zone
);
CREATE TABLE public.org_pro_service_configs (
    "organizationId" uuid NOT NULL,
    "rateLowPerHour" numeric(10,2),
    "rateHighPerHour" numeric(10,2),
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.org_vault_recovery_shares (
    "shareId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "shareIndex" smallint NOT NULL,
    "totalShares" smallint NOT NULL,
    threshold smallint NOT NULL,
    "holderHint" text,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "deletedDate" timestamp with time zone,
    "modifiedByUserId" uuid
);
CREATE TABLE public.organization_first_owner_claims (
    "organizationId" uuid NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.organization_vault_handovers (
    "organizationId" uuid NOT NULL,
    "toKekVersion" integer NOT NULL,
    "fromCanaryCiphertext" text NOT NULL,
    "toCanaryCiphertext" text NOT NULL,
    "sealedToken" text,
    "sealedFromKey" text,
    "returnTo" text,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "completedAt" timestamp with time zone
);
CREATE TABLE public.organization_vault_kek_retirements (
    "organizationId" uuid NOT NULL,
    "kekVersion" integer NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "destroyAfter" timestamp with time zone NOT NULL,
    "checkedAt" timestamp with time zone
);
CREATE TABLE public.organization_vault_operations (
    "operationId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    kind text NOT NULL,
    status text DEFAULT 'running'::text NOT NULL,
    "startedAt" timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    "endedAt" timestamp with time zone,
    done integer DEFAULT 0 NOT NULL,
    failed integer DEFAULT 0 NOT NULL,
    total integer DEFAULT 0 NOT NULL,
    error jsonb
);
CREATE TABLE public.organization_vault_run_grants (
    "organizationId" uuid NOT NULL,
    "flowRunIds" uuid[] NOT NULL,
    "kekVersion" integer NOT NULL,
    "sealTransitKeyName" text,
    "sealedKDerived" text,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.organization_vaults (
    "orgVaultId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "transitKeyName" text NOT NULL,
    "kekVersion" integer DEFAULT 1 NOT NULL,
    status public.org_vault_status_enum DEFAULT 'UNINITIALIZED'::public.org_vault_status_enum NOT NULL,
    "canaryCiphertext" text,
    "canaryExpected" text DEFAULT 'kf-canary-v1'::text NOT NULL,
    "vaultEntityId" text,
    "pendingCanaryCiphertext" text,
    "pendingKekVersion" integer,
    "rotatedAt" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "deletedDate" timestamp with time zone,
    "modifiedByUserId" uuid,
    "sealedKDerived" text,
    "sealedKekVersion" integer,
    "sealTransitKeyName" text,
    "autoUnsealEnabled" boolean DEFAULT true NOT NULL
);
CREATE TABLE public.organizations (
    "organizationId" uuid DEFAULT uuidv7() NOT NULL,
    name character varying NOT NULL,
    slug character varying NOT NULL,
    "isActive" boolean DEFAULT true NOT NULL,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "runsMaxConcurrent" integer DEFAULT 5 NOT NULL,
    "runsPriorityTier" public.run_priority_tier_enum DEFAULT 'DEFAULT'::public.run_priority_tier_enum NOT NULL,
    "assistMode" public.assist_mode_enum DEFAULT 'PLATFORM_KEY'::public.assist_mode_enum NOT NULL,
    "flowFailureContacts" text[] DEFAULT '{}'::text[] NOT NULL,
    "externalOrgId" character varying(128),
    "runsMinScheduleIntervalSeconds" integer DEFAULT 900 NOT NULL,
    "assistDisallowUserByoKey" boolean DEFAULT false NOT NULL,
    "staffSuspendedAt" timestamp with time zone,
    "agentSecretsEnabled" boolean DEFAULT false NOT NULL
);
CREATE TABLE public.password_link_codes_pending (
    id bigint NOT NULL,
    "userId" uuid NOT NULL,
    "codeHash" text NOT NULL,
    "expiresAt" timestamp with time zone NOT NULL
);
ALTER TABLE public.password_link_codes_pending ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.password_link_codes_pending_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);
CREATE TABLE public.pending_run_cancel_events (
    "flowRunId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowId" uuid NOT NULL,
    "flowName" text,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "claimedAt" timestamp with time zone
);
CREATE TABLE public.permissions (
    "permissionId" uuid DEFAULT uuidv7() NOT NULL,
    name character varying NOT NULL,
    description character varying,
    "permissionENUM" public.permission_enum NOT NULL,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.platform_audit_logs (
    id uuid DEFAULT uuidv7() NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "actorUserId" uuid NOT NULL,
    "actorRole" character varying(32) NOT NULL,
    action character varying(128) NOT NULL,
    "targetOrgId" uuid,
    "targetResourceType" character varying(32),
    "targetResourceId" character varying(128),
    metadata jsonb,
    "impersonationSessionId" uuid
);
CREATE TABLE public.platform_event_logs (
    id uuid DEFAULT uuidv7() NOT NULL,
    "occurredAt" timestamp with time zone NOT NULL,
    "eventName" character varying(128) NOT NULL,
    "organizationId" uuid,
    "actorUserId" uuid,
    payload jsonb NOT NULL,
    "redactionStatus" character varying(16) DEFAULT 'redacted'::character varying NOT NULL,
    "impersonationSessionId" uuid
);
CREATE TABLE public.platform_health_transitions (
    id uuid DEFAULT gen_random_uuid() CONSTRAINT platform_health_transition_id_not_null NOT NULL,
    "entityId" character varying(64) CONSTRAINT platform_health_transition_entity_id_not_null NOT NULL,
    "fromStatus" character varying(16) CONSTRAINT platform_health_transition_from_status_not_null NOT NULL,
    "toStatus" character varying(16) CONSTRAINT platform_health_transition_to_status_not_null NOT NULL,
    "atTs" timestamp with time zone CONSTRAINT platform_health_transition_at_ts_not_null NOT NULL,
    "errorSummary" character varying(200),
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT platform_health_transition_created_at_not_null NOT NULL,
    CONSTRAINT "CHK_health_transition_from_status" CHECK ((("fromStatus")::text = ANY ((ARRAY['up'::character varying, 'down'::character varying, 'unknown'::character varying])::text[]))),
    CONSTRAINT "CHK_health_transition_to_status" CHECK ((("toStatus")::text = ANY ((ARRAY['up'::character varying, 'down'::character varying])::text[])))
);
CREATE TABLE public.platform_settings (
    key character varying(128) NOT NULL,
    value text NOT NULL,
    description text,
    "updatedAt" timestamp with time zone DEFAULT now() CONSTRAINT platform_settings_updated_at_not_null NOT NULL,
    "updatedBy" uuid
);
CREATE TABLE public.pro_service_quote_settings (
    id text NOT NULL,
    "defaultRateLowPerHour" numeric(10,2),
    "defaultRateHighPerHour" numeric(10,2),
    "webhookUrl" text,
    "webhookSecretEncrypted" text,
    "updatedByUserId" uuid,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_pro_service_quote_settings_singleton CHECK ((id = 'singleton'::text))
);
CREATE TABLE public.pro_service_quotes (
    id uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowId" uuid,
    "requesterUserId" uuid NOT NULL,
    status public.quote_status_enum DEFAULT 'OPEN'::public.quote_status_enum NOT NULL,
    "assignedAdminUserId" uuid,
    "estimatedMinutesLow" integer NOT NULL,
    "estimatedMinutesHigh" integer NOT NULL,
    "rateLowPerHour" numeric(10,2),
    "rateHighPerHour" numeric(10,2),
    "headlineSummary" character varying(240) NOT NULL,
    narrative text NOT NULL,
    "conversationSummary" text,
    "orgNotes" text,
    "adminNotes" text,
    "submittedAt" timestamp with time zone NOT NULL,
    "inProgressAt" timestamp with time zone,
    "closedAt" timestamp with time zone,
    "closedByUserId" uuid,
    "closeReason" public.quote_close_reason_enum,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.refresh_token_sessions (
    "refreshTokenSessionId" uuid DEFAULT uuidv7() NOT NULL,
    platform character varying(16) DEFAULT 'web'::character varying NOT NULL,
    "deviceInfo" character varying(512),
    "lastUsed" timestamp with time zone DEFAULT now() NOT NULL,
    "expiresAt" timestamp with time zone NOT NULL,
    "userId" uuid NOT NULL,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "jtiSha256" character varying(64) NOT NULL
);
CREATE TABLE public.refused_flow_compute (
    "flowRunId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    refusals integer DEFAULT 1 NOT NULL,
    "lastRefusal" text NOT NULL,
    "nextAttemptAt" timestamp with time zone
);
CREATE TABLE public.role_memberships (
    "roleMembershipId" uuid DEFAULT uuidv7() NOT NULL,
    "roleId" uuid NOT NULL,
    "userId" uuid NOT NULL,
    "organizationId" uuid,
    "isActive" boolean DEFAULT true NOT NULL,
    "deactivatedAt" timestamp with time zone,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.role_permissions (
    "rolePermissionId" uuid DEFAULT uuidv7() NOT NULL,
    "roleId" uuid NOT NULL,
    "permissionId" uuid NOT NULL,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.roles (
    "roleId" uuid DEFAULT uuidv7() NOT NULL,
    name character varying NOT NULL,
    description character varying,
    "roleENUM" public.role_enum,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.run_artifacts (
    "runArtifactId" uuid DEFAULT uuidv7() CONSTRAINT "run_artifact_runArtifactId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "run_artifact_organizationId_not_null1" NOT NULL,
    "flowRunId" uuid CONSTRAINT "run_artifact_flowRunId_not_null1" NOT NULL,
    "vertexId" character varying(64) CONSTRAINT "run_artifact_vertexId_not_null1" NOT NULL,
    "destinationKind" public.destination_kind_enum CONSTRAINT "run_artifact_destinationKind_not_null1" NOT NULL,
    "destinationRef" jsonb CONSTRAINT "run_artifact_destinationRef_not_null1" NOT NULL,
    filename character varying(255) CONSTRAINT run_artifact_filename_not_null1 NOT NULL,
    "mimeType" character varying(127) CONSTRAINT "run_artifact_mimeType_not_null1" NOT NULL,
    "sizeBytes" bigint CONSTRAINT "run_artifact_sizeBytes_not_null1" NOT NULL,
    checksum character varying(64) CONSTRAINT run_artifact_checksum_not_null1 NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_createdAt_not_null1" NOT NULL,
    "expiresAt" timestamp with time zone,
    "metadataJson" jsonb,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "sweepAttempts" integer DEFAULT 0 NOT NULL,
    "sweepRetryAt" timestamp with time zone
)
PARTITION BY RANGE ("createdAt");
CREATE TABLE public.run_artifacts_default (
    "runArtifactId" uuid DEFAULT uuidv7() CONSTRAINT "run_artifact_runArtifactId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "run_artifact_organizationId_not_null1" NOT NULL,
    "flowRunId" uuid CONSTRAINT "run_artifact_flowRunId_not_null1" NOT NULL,
    "vertexId" character varying(64) CONSTRAINT "run_artifact_vertexId_not_null1" NOT NULL,
    "destinationKind" public.destination_kind_enum CONSTRAINT "run_artifact_destinationKind_not_null1" NOT NULL,
    "destinationRef" jsonb CONSTRAINT "run_artifact_destinationRef_not_null1" NOT NULL,
    filename character varying(255) CONSTRAINT run_artifact_filename_not_null1 NOT NULL,
    "mimeType" character varying(127) CONSTRAINT "run_artifact_mimeType_not_null1" NOT NULL,
    "sizeBytes" bigint CONSTRAINT "run_artifact_sizeBytes_not_null1" NOT NULL,
    checksum character varying(64) CONSTRAINT run_artifact_checksum_not_null1 NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_createdAt_not_null1" NOT NULL,
    "expiresAt" timestamp with time zone,
    "metadataJson" jsonb,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "sweepAttempts" integer DEFAULT 0 CONSTRAINT "run_artifacts_sweepAttempts_not_null" NOT NULL,
    "sweepRetryAt" timestamp with time zone
);
CREATE TABLE public.run_artifacts_y2026m12 (
    "runArtifactId" uuid DEFAULT uuidv7() CONSTRAINT "run_artifact_runArtifactId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "run_artifact_organizationId_not_null1" NOT NULL,
    "flowRunId" uuid CONSTRAINT "run_artifact_flowRunId_not_null1" NOT NULL,
    "vertexId" character varying(64) CONSTRAINT "run_artifact_vertexId_not_null1" NOT NULL,
    "destinationKind" public.destination_kind_enum CONSTRAINT "run_artifact_destinationKind_not_null1" NOT NULL,
    "destinationRef" jsonb CONSTRAINT "run_artifact_destinationRef_not_null1" NOT NULL,
    filename character varying(255) CONSTRAINT run_artifact_filename_not_null1 NOT NULL,
    "mimeType" character varying(127) CONSTRAINT "run_artifact_mimeType_not_null1" NOT NULL,
    "sizeBytes" bigint CONSTRAINT "run_artifact_sizeBytes_not_null1" NOT NULL,
    checksum character varying(64) CONSTRAINT run_artifact_checksum_not_null1 NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_createdAt_not_null1" NOT NULL,
    "expiresAt" timestamp with time zone,
    "metadataJson" jsonb,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "sweepAttempts" integer DEFAULT 0 CONSTRAINT "run_artifacts_sweepAttempts_not_null" NOT NULL,
    "sweepRetryAt" timestamp with time zone
);
CREATE TABLE public.run_artifacts_y2027m01 (
    "runArtifactId" uuid DEFAULT uuidv7() CONSTRAINT "run_artifact_runArtifactId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "run_artifact_organizationId_not_null1" NOT NULL,
    "flowRunId" uuid CONSTRAINT "run_artifact_flowRunId_not_null1" NOT NULL,
    "vertexId" character varying(64) CONSTRAINT "run_artifact_vertexId_not_null1" NOT NULL,
    "destinationKind" public.destination_kind_enum CONSTRAINT "run_artifact_destinationKind_not_null1" NOT NULL,
    "destinationRef" jsonb CONSTRAINT "run_artifact_destinationRef_not_null1" NOT NULL,
    filename character varying(255) CONSTRAINT run_artifact_filename_not_null1 NOT NULL,
    "mimeType" character varying(127) CONSTRAINT "run_artifact_mimeType_not_null1" NOT NULL,
    "sizeBytes" bigint CONSTRAINT "run_artifact_sizeBytes_not_null1" NOT NULL,
    checksum character varying(64) CONSTRAINT run_artifact_checksum_not_null1 NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_createdAt_not_null1" NOT NULL,
    "expiresAt" timestamp with time zone,
    "metadataJson" jsonb,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "sweepAttempts" integer DEFAULT 0 CONSTRAINT "run_artifacts_sweepAttempts_not_null" NOT NULL,
    "sweepRetryAt" timestamp with time zone
);
CREATE TABLE public.run_artifacts_y2027m02 (
    "runArtifactId" uuid DEFAULT uuidv7() CONSTRAINT "run_artifact_runArtifactId_not_null1" NOT NULL,
    "organizationId" uuid CONSTRAINT "run_artifact_organizationId_not_null1" NOT NULL,
    "flowRunId" uuid CONSTRAINT "run_artifact_flowRunId_not_null1" NOT NULL,
    "vertexId" character varying(64) CONSTRAINT "run_artifact_vertexId_not_null1" NOT NULL,
    "destinationKind" public.destination_kind_enum CONSTRAINT "run_artifact_destinationKind_not_null1" NOT NULL,
    "destinationRef" jsonb CONSTRAINT "run_artifact_destinationRef_not_null1" NOT NULL,
    filename character varying(255) CONSTRAINT run_artifact_filename_not_null1 NOT NULL,
    "mimeType" character varying(127) CONSTRAINT "run_artifact_mimeType_not_null1" NOT NULL,
    "sizeBytes" bigint CONSTRAINT "run_artifact_sizeBytes_not_null1" NOT NULL,
    checksum character varying(64) CONSTRAINT run_artifact_checksum_not_null1 NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_createdAt_not_null1" NOT NULL,
    "expiresAt" timestamp with time zone,
    "metadataJson" jsonb,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_createdDate_not_null1" NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() CONSTRAINT "run_artifact_updatedDate_not_null1" NOT NULL,
    "modifiedByUserId" uuid,
    "sweepAttempts" integer DEFAULT 0 CONSTRAINT "run_artifacts_sweepAttempts_not_null" NOT NULL,
    "sweepRetryAt" timestamp with time zone
);
CREATE TABLE public.runners (
    "runnerId" uuid DEFAULT gen_random_uuid() NOT NULL,
    hostname text NOT NULL,
    "selfHosted" boolean DEFAULT false NOT NULL,
    capabilities text[],
    "lastHeartbeatAt" timestamp with time zone,
    active boolean DEFAULT true NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.secret_access_logs (
    "accessLogId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid,
    "secretRefId" uuid,
    "actorType" public.secret_access_logs_actortype_enum NOT NULL,
    "actorId" text NOT NULL,
    action public.secret_access_logs_action_enum NOT NULL,
    source public.secret_access_logs_source_enum NOT NULL,
    "ipAddress" inet,
    succeeded boolean NOT NULL,
    "errorReason" text,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "flowRunId" uuid
);
CREATE TABLE public.secret_refs (
    "secretRefId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    name text NOT NULL,
    kind public.secret_kind_enum NOT NULL,
    "vaultPath" text NOT NULL,
    "isActive" boolean DEFAULT true NOT NULL,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "wrappedDek" text,
    "kekVersion" integer,
    "migrationState" public.secret_ref_migration_state_enum DEFAULT 'PHASE1'::public.secret_ref_migration_state_enum NOT NULL,
    "pendingKvDestroyVersion" integer,
    "valueVersion" integer DEFAULT 0 NOT NULL,
    "madeFor" public.secret_made_for_enum,
    "allowedOnAgents" boolean DEFAULT false NOT NULL,
    "valueChangedAt" timestamp with time zone DEFAULT now(),
    CONSTRAINT "CK_secret_refs_pending_destroy_phase2" CHECK ((("pendingKvDestroyVersion" IS NULL) OR ("migrationState" = 'PHASE2'::public.secret_ref_migration_state_enum))),
    CONSTRAINT "CK_secret_refs_phase2_envelope" CHECK ((("migrationState" <> 'PHASE2'::public.secret_ref_migration_state_enum) OR (("wrappedDek" IS NOT NULL) AND ("kekVersion" IS NOT NULL))))
);
CREATE TABLE public.secret_value_purges (
    "vaultPath" text NOT NULL,
    "organizationId" uuid NOT NULL,
    "wasInUse" boolean DEFAULT true NOT NULL,
    plaintext boolean DEFAULT false NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "destroyAfter" timestamp with time zone NOT NULL
);
CREATE TABLE public.slack_processed_events (
    "triggerId" uuid NOT NULL,
    "eventId" text NOT NULL,
    "processedAt" timestamp with time zone DEFAULT now() NOT NULL,
    "enqueuedAt" timestamp with time zone
);
CREATE TABLE public.template_categories (
    "templateId" uuid NOT NULL,
    "categoryId" uuid NOT NULL
);
CREATE TABLE public.template_installs (
    "installId" uuid DEFAULT uuidv7() NOT NULL,
    "templateId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.template_ratings (
    "ratingId" uuid DEFAULT uuidv7() NOT NULL,
    "templateId" uuid NOT NULL,
    "userId" uuid NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.template_reports (
    "reportId" uuid DEFAULT uuidv7() NOT NULL,
    "templateId" uuid NOT NULL,
    "reportedByUserId" uuid NOT NULL,
    "organizationId" uuid NOT NULL,
    reason public.template_report_reason_enum NOT NULL,
    note text,
    status public.template_report_status_enum DEFAULT 'OPEN'::public.template_report_status_enum NOT NULL,
    "resolvedByUserId" uuid,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.templates (
    "templateId" uuid DEFAULT uuidv7() NOT NULL,
    scope public.templates_scope_enum NOT NULL,
    "organizationId" uuid,
    name character varying(255) NOT NULL,
    description text,
    icon character varying(64),
    gradient character varying(32),
    nodes jsonb NOT NULL,
    edges jsonb NOT NULL,
    "createdBy" uuid,
    "updatedBy" uuid,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL,
    "aiSummary" text,
    "aiUsageNotes" text,
    "lockVersion" integer NOT NULL,
    status public.templates_status_enum DEFAULT 'ACTIVE'::public.templates_status_enum NOT NULL,
    "deletedDate" timestamp with time zone,
    "publishedByUserId" uuid,
    attribution public.template_attribution_enum,
    "reviewStatus" public.template_review_status_enum,
    "scanVerdict" jsonb,
    "sourceFlowId" uuid,
    "installCount" integer DEFAULT 0 NOT NULL,
    "reportCount" integer DEFAULT 0 NOT NULL,
    "reviewNote" text,
    "pendingNodes" jsonb,
    "pendingEdges" jsonb,
    "pendingScanVerdict" jsonb,
    "pendingReviewStatus" public.template_review_status_enum,
    "approvedAt" timestamp with time zone,
    "pendingMetadata" jsonb,
    CONSTRAINT ck_template_community_moderation CHECK ((((scope = 'COMMUNITY'::public.templates_scope_enum) AND ("reviewStatus" IS NOT NULL) AND ("publishedByUserId" IS NOT NULL) AND (attribution IS NOT NULL)) OR ((scope <> 'COMMUNITY'::public.templates_scope_enum) AND ("reviewStatus" IS NULL) AND ("publishedByUserId" IS NULL) AND (attribution IS NULL)))),
    CONSTRAINT ck_template_scope_org_coherence CHECK ((((scope = 'PLATFORM'::public.templates_scope_enum) AND ("organizationId" IS NULL)) OR ((scope = ANY (ARRAY['ORG'::public.templates_scope_enum, 'COMMUNITY'::public.templates_scope_enum])) AND ("organizationId" IS NOT NULL))))
);
CREATE TABLE public.tier_org_configs (
    "organizationId" uuid NOT NULL,
    provider_allowlist text[] DEFAULT '{}'::text[] NOT NULL,
    model_disclosure boolean DEFAULT false NOT NULL,
    "updatedByUserId" uuid,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.tier_routings (
    id uuid DEFAULT uuidv7() NOT NULL,
    "tierKey" public.tier_routings_tier_key_enum NOT NULL,
    version character varying(16) NOT NULL,
    status character varying(16) DEFAULT 'DRAFT'::character varying NOT NULL,
    candidates jsonb NOT NULL,
    "capabilityFloor" jsonb NOT NULL,
    "slaProfile" jsonb NOT NULL,
    "publishedAt" timestamp with time zone,
    "publishedByUserId" uuid,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    revision integer DEFAULT 1 NOT NULL,
    CONSTRAINT chk_tier_routings_candidates CHECK (((jsonb_typeof(candidates) = 'array'::text) AND (jsonb_array_length(candidates) > 0))),
    CONSTRAINT chk_tier_routings_status CHECK (((((status)::text = 'DRAFT'::text) AND ("publishedAt" IS NULL)) OR (((status)::text = 'PUBLISHED'::text) AND ("publishedAt" IS NOT NULL))))
);
CREATE TABLE public.token_webhook_configs (
    "organizationId" uuid NOT NULL,
    "tokenSvcOrgId" uuid,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL,
    "alertWebhookSecretRefId" uuid,
    "billingWebhookSecretRefId" uuid
);
CREATE TABLE public.trigger_poll_cursors (
    id uuid DEFAULT uuidv7() NOT NULL,
    "triggerId" uuid NOT NULL,
    "cursorValue" text,
    "organizationId" uuid NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.triggers (
    "triggerId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid NOT NULL,
    "flowId" uuid NOT NULL,
    "vertexId" text NOT NULL,
    kind public.triggers_kind_enum NOT NULL,
    name text,
    enabled boolean DEFAULT true NOT NULL,
    config jsonb DEFAULT '{}'::jsonb NOT NULL,
    "signingSecretRefId" uuid,
    "lastTriggeredAt" timestamp with time zone,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "modifiedByUserId" uuid,
    "pollingSecretRefId" uuid,
    "nextFireAt" timestamp with time zone,
    "disabledReason" public.trigger_disabled_reason_enum
);
CREATE TABLE public.unsent_usage (
    "organizationId" uuid NOT NULL,
    "idempotencyKey" text NOT NULL,
    vendor text NOT NULL,
    model text NOT NULL,
    body jsonb NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    "nextAttemptAt" timestamp with time zone NOT NULL,
    "lastFailure" text,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE public.users (
    "userId" uuid DEFAULT uuidv7() NOT NULL,
    "emailOrUserName" character varying NOT NULL,
    name character varying NOT NULL,
    "hashedPassword" character varying,
    "verificationCode" uuid DEFAULT public.uuid_generate_v4() NOT NULL,
    "verificationCodeExpiry" timestamp with time zone,
    "userVerified" boolean DEFAULT false NOT NULL,
    "googleUserId" character varying,
    "appleUserId" character varying,
    "facebookUserId" character varying,
    "tokenVersion" integer DEFAULT 0 NOT NULL,
    "preferredLanguage" character varying(5),
    "preferredTheme" character varying(16),
    "notificationPreferences" jsonb,
    "isAccountActive" boolean DEFAULT true NOT NULL,
    "modifiedByUserId" uuid,
    "deletedDate" timestamp with time zone,
    "createdDate" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedDate" timestamp with time zone DEFAULT now() NOT NULL,
    "passwordResetCodeHash" text,
    "passwordResetCodeExpiresAt" timestamp with time zone,
    "mustChangePassword" boolean DEFAULT false NOT NULL
);
CREATE TABLE public.webhook_deliveries (
    "webhookDeliveryId" uuid DEFAULT uuidv7() NOT NULL,
    "organizationId" uuid,
    "triggerId" uuid,
    "flowId" uuid,
    "flowRunId" uuid,
    result public.webhook_deliveries_result_enum NOT NULL,
    "receivedAt" timestamp with time zone DEFAULT now() NOT NULL,
    "sourceIp" inet,
    "userAgent" text,
    "bodyHash" text,
    "sigHeader" text,
    status integer NOT NULL,
    "latencyMs" integer,
    "errorMessage" text,
    direction public.webhook_direction_enum DEFAULT 'inbound'::public.webhook_direction_enum NOT NULL,
    verified boolean DEFAULT false NOT NULL,
    "eventType" character varying(100),
    "vendorEventId" character varying(128)
);
CREATE TABLE runner_v1.step_sets (
    "stepSetId" uuid NOT NULL,
    steps text[] NOT NULL
);
CREATE TABLE runner_v1.workers (
    "workerId" text NOT NULL,
    tiers public.run_priority_tier_enum[] NOT NULL,
    steps jsonb NOT NULL,
    "heartbeatAt" timestamp with time zone DEFAULT now() NOT NULL,
    claims bigint DEFAULT 0 NOT NULL,
    "lastHigh" uuid DEFAULT gen_random_uuid() NOT NULL,
    "lastDefault" uuid DEFAULT gen_random_uuid() NOT NULL,
    "lastLow" uuid DEFAULT gen_random_uuid() NOT NULL,
    "runnerVersion" text,
    "runnerInstanceId" text,
    "startedAt" timestamp with time zone DEFAULT now() NOT NULL
);
ALTER TABLE ONLY public.flow_run_vertex_results ATTACH PARTITION public.flow_run_vertex_results_default DEFAULT;
ALTER TABLE ONLY public.flow_run_vertex_results ATTACH PARTITION public.flow_run_vertex_results_y2026m12 FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
ALTER TABLE ONLY public.flow_run_vertex_results ATTACH PARTITION public.flow_run_vertex_results_y2027m01 FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00');
ALTER TABLE ONLY public.flow_run_vertex_results ATTACH PARTITION public.flow_run_vertex_results_y2027m02 FOR VALUES FROM ('2027-02-01 00:00:00+00') TO ('2027-03-01 00:00:00+00');
ALTER TABLE ONLY public.flow_runs ATTACH PARTITION public.flow_runs_default DEFAULT;
ALTER TABLE ONLY public.flow_runs ATTACH PARTITION public.flow_runs_y2026m12 FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
ALTER TABLE ONLY public.flow_runs ATTACH PARTITION public.flow_runs_y2027m01 FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00');
ALTER TABLE ONLY public.flow_runs ATTACH PARTITION public.flow_runs_y2027m02 FOR VALUES FROM ('2027-02-01 00:00:00+00') TO ('2027-03-01 00:00:00+00');
ALTER TABLE ONLY public.run_artifacts ATTACH PARTITION public.run_artifacts_default DEFAULT;
ALTER TABLE ONLY public.run_artifacts ATTACH PARTITION public.run_artifacts_y2026m12 FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
ALTER TABLE ONLY public.run_artifacts ATTACH PARTITION public.run_artifacts_y2027m01 FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00');
ALTER TABLE ONLY public.run_artifacts ATTACH PARTITION public.run_artifacts_y2027m02 FOR VALUES FROM ('2027-02-01 00:00:00+00') TO ('2027-03-01 00:00:00+00');
ALTER TABLE ONLY public.migrations ALTER COLUMN id SET DEFAULT nextval('public.migrations_id_seq'::regclass);
ALTER TABLE ONLY public.roles
    ADD CONSTRAINT "PK_063641821e80743e4c3eb788515" PRIMARY KEY ("roleId");
ALTER TABLE ONLY public.org_vault_recovery_shares
    ADD CONSTRAINT "PK_0a41809b242143de98cbf80462e" PRIMARY KEY ("shareId");
ALTER TABLE ONLY public.categories
    ADD CONSTRAINT "PK_10c1b454629a8cef1a75818564c" PRIMARY KEY ("categoryId");
ALTER TABLE ONLY public.templates
    ADD CONSTRAINT "PK_11c1b126d78371d296e4ec0dbdf" PRIMARY KEY ("templateId");
ALTER TABLE ONLY public.role_memberships
    ADD CONSTRAINT "PK_28c41349f329e39eb6ab9c1d42e" PRIMARY KEY ("roleMembershipId");
ALTER TABLE ONLY public.template_categories
    ADD CONSTRAINT "PK_33d11233cc84cc01dea6cd1493c" PRIMARY KEY ("templateId", "categoryId");
ALTER TABLE ONLY public.refresh_token_sessions
    ADD CONSTRAINT "PK_41f2737727db06c1ac2fbbbd1c9" PRIMARY KEY ("refreshTokenSessionId");
ALTER TABLE ONLY public.organizations
    ADD CONSTRAINT "PK_451fcf43681806be08c228ef8ea" PRIMARY KEY ("organizationId");
ALTER TABLE ONLY public.migrations
    ADD CONSTRAINT "PK_8c82d7f526340ab734260ea46be" PRIMARY KEY (id);
ALTER TABLE ONLY public.flow_secret_bindings
    ADD CONSTRAINT "PK_91f459f1089ea55b3d41b7f3bc2" PRIMARY KEY ("flowSecretBindingId");
ALTER TABLE ONLY public.component_ai_metadata
    ADD CONSTRAINT "PK_9af692889c5bc215bc9b3114b4d" PRIMARY KEY ("componentId");
ALTER TABLE ONLY public.users
    ADD CONSTRAINT "PK_a06d29e81a4b836dddfd684ab87" PRIMARY KEY ("userId");
ALTER TABLE ONLY public.permissions
    ADD CONSTRAINT "PK_a55c3b2e8348cb9fd2096e890ab" PRIMARY KEY ("permissionId");
ALTER TABLE ONLY public.agent_secret_deliveries
    ADD CONSTRAINT "PK_agent_secret_deliveries" PRIMARY KEY ("flowRunId", nonce);
ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT "PK_alerts" PRIMARY KEY ("alertId");
ALTER TABLE ONLY public.billing_event_deliveries
    ADD CONSTRAINT "PK_billing_event_deliveries" PRIMARY KEY (id);
ALTER TABLE ONLY public.organization_vaults
    ADD CONSTRAINT "PK_c010abfbb6842bfc4257c37d5d2" PRIMARY KEY ("orgVaultId");
ALTER TABLE ONLY public.connector_instances
    ADD CONSTRAINT "PK_connector_instances" PRIMARY KEY ("connectorInstanceId");
ALTER TABLE ONLY public.connector_rate_limits
    ADD CONSTRAINT "PK_connector_rate_limits" PRIMARY KEY ("connectorRateLimitId");
ALTER TABLE ONLY public.connectors
    ADD CONSTRAINT "PK_connectors" PRIMARY KEY ("connectorId");
ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT "PK_d2259a9d138470796aed002c670" PRIMARY KEY ("rolePermissionId");
ALTER TABLE ONLY public.flows
    ADD CONSTRAINT "PK_d42bc63faf04df5e8a9b1fb3de8" PRIMARY KEY ("flowId");
ALTER TABLE ONLY public.secret_refs
    ADD CONSTRAINT "PK_e7cfc6bcef48c52db2dda3bffa0" PRIMARY KEY ("secretRefId");
ALTER TABLE ONLY public.flow_dependency_edges
    ADD CONSTRAINT "PK_flow_dependency_edges" PRIMARY KEY ("flowDependencyEdgeId");
ALTER TABLE ONLY public.flow_run_vertex_results
    ADD CONSTRAINT "PK_flow_run_vertex_results" PRIMARY KEY ("flowRunVertexResultId", "createdAt");
ALTER TABLE ONLY public.flow_runs
    ADD CONSTRAINT "PK_flow_runs" PRIMARY KEY ("flowRunId", "enqueuedAt");
ALTER TABLE ONLY public.flow_versions
    ADD CONSTRAINT "PK_flow_versions" PRIMARY KEY ("flowVersionId");
ALTER TABLE ONLY public.run_artifacts
    ADD CONSTRAINT "PK_run_artifact" PRIMARY KEY ("runArtifactId", "createdAt");
ALTER TABLE ONLY public.runners
    ADD CONSTRAINT "PK_runners" PRIMARY KEY ("runnerId");
ALTER TABLE ONLY public.token_webhook_configs
    ADD CONSTRAINT "PK_token_webhook_configs" PRIMARY KEY ("organizationId");
ALTER TABLE ONLY public.trigger_poll_cursors
    ADD CONSTRAINT "PK_trigger_poll_cursors" PRIMARY KEY (id);
ALTER TABLE ONLY public.triggers
    ADD CONSTRAINT "PK_triggers" PRIMARY KEY ("triggerId");
ALTER TABLE ONLY public.webhook_deliveries
    ADD CONSTRAINT "PK_webhook_deliveries" PRIMARY KEY ("webhookDeliveryId");
ALTER TABLE ONLY public.flow_versions
    ADD CONSTRAINT "UQ_9ff21dc4aaf37f4214c14090ade" UNIQUE ("flowId", "versionNumber");
ALTER TABLE ONLY public.connector_instances
    ADD CONSTRAINT "UQ_connector_instances_org_name" UNIQUE ("organizationId", name);
ALTER TABLE ONLY public.connectors
    ADD CONSTRAINT "UQ_connectors_vendor" UNIQUE (vendor);
ALTER TABLE ONLY public.flow_secret_bindings
    ADD CONSTRAINT "UQ_flow_secret_bindings_flow_version_node_field" UNIQUE ("flowId", "flowVersionId", "nodeId", "fieldPath");
ALTER TABLE ONLY public.organization_vaults
    ADD CONSTRAINT "UQ_organization_vaults_org" UNIQUE ("organizationId");
ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT "UQ_role_permissions_role_permission" UNIQUE ("roleId", "permissionId");
ALTER TABLE ONLY public.trigger_poll_cursors
    ADD CONSTRAINT "UQ_trigger_poll_cursors_triggerId" UNIQUE ("triggerId");
ALTER TABLE ONLY public.agents
    ADD CONSTRAINT agents_pkey PRIMARY KEY ("agentId");
ALTER TABLE ONLY public.assist_conversations
    ADD CONSTRAINT assist_conversations_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.assist_messages
    ADD CONSTRAINT assist_messages_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.assist_org_configs
    ADD CONSTRAINT assist_org_configs_pkey PRIMARY KEY ("organizationId");
ALTER TABLE ONLY public.assist_platform_configs
    ADD CONSTRAINT assist_platform_configs_pkey PRIMARY KEY ("assistPlatformConfigId");
ALTER TABLE ONLY public.connector_instance_usages
    ADD CONSTRAINT connector_instance_usages_pkey PRIMARY KEY ("connectorInstanceUsageId");
ALTER TABLE ONLY public.connector_oauth_apps
    ADD CONSTRAINT connector_oauth_apps_pkey PRIMARY KEY ("connectorOauthAppId");
ALTER TABLE ONLY public.consent_acknowledgements
    ADD CONSTRAINT consent_acknowledgements_pkey PRIMARY KEY ("ackId");
ALTER TABLE ONLY public.consent_notices
    ADD CONSTRAINT consent_notices_pkey PRIMARY KEY ("noticeId");
ALTER TABLE ONLY public.conversation_messages
    ADD CONSTRAINT conversation_messages_pkey PRIMARY KEY ("conversationMessageId");
ALTER TABLE ONLY public.conversations
    ADD CONSTRAINT conversations_pkey PRIMARY KEY ("conversationId");
ALTER TABLE ONLY public.flow_diagnoses
    ADD CONSTRAINT flow_diagnoses_pkey PRIMARY KEY ("diagnosisId");
ALTER TABLE ONLY public.flow_run_vertex_results_default
    ADD CONSTRAINT flow_run_vertex_results_default_pkey PRIMARY KEY ("flowRunVertexResultId", "createdAt");
ALTER TABLE ONLY public.flow_run_vertex_results_y2026m12
    ADD CONSTRAINT flow_run_vertex_results_y2026m12_pkey PRIMARY KEY ("flowRunVertexResultId", "createdAt");
ALTER TABLE ONLY public.flow_run_vertex_results_y2027m01
    ADD CONSTRAINT flow_run_vertex_results_y2027m01_pkey PRIMARY KEY ("flowRunVertexResultId", "createdAt");
ALTER TABLE ONLY public.flow_run_vertex_results_y2027m02
    ADD CONSTRAINT flow_run_vertex_results_y2027m02_pkey PRIMARY KEY ("flowRunVertexResultId", "createdAt");
ALTER TABLE ONLY public.flow_runs_default
    ADD CONSTRAINT flow_runs_default_pkey PRIMARY KEY ("flowRunId", "enqueuedAt");
ALTER TABLE ONLY public.flow_runs_y2026m12
    ADD CONSTRAINT flow_runs_y2026m12_pkey PRIMARY KEY ("flowRunId", "enqueuedAt");
ALTER TABLE ONLY public.flow_runs_y2027m01
    ADD CONSTRAINT flow_runs_y2027m01_pkey PRIMARY KEY ("flowRunId", "enqueuedAt");
ALTER TABLE ONLY public.flow_runs_y2027m02
    ADD CONSTRAINT flow_runs_y2027m02_pkey PRIMARY KEY ("flowRunId", "enqueuedAt");
ALTER TABLE ONLY public.flow_todo_items
    ADD CONSTRAINT flow_todo_items_pkey PRIMARY KEY ("flowTodoItemId");
ALTER TABLE ONLY public.impersonation_elevations
    ADD CONSTRAINT impersonation_elevations_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.impersonation_sessions
    ADD CONSTRAINT impersonation_sessions_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.mcp_server_flows
    ADD CONSTRAINT mcp_server_flows_pkey PRIMARY KEY ("mcpServerFlowId");
ALTER TABLE ONLY public.mcp_server_tool_names
    ADD CONSTRAINT mcp_server_tool_names_pkey PRIMARY KEY ("mcpServerToolNameId");
ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT mcp_servers_pkey PRIMARY KEY ("mcpServerId");
ALTER TABLE ONLY public.notifications
    ADD CONSTRAINT notifications_pkey PRIMARY KEY ("notificationId");
ALTER TABLE ONLY public.oauth_authorization_codes
    ADD CONSTRAINT oauth_authorization_codes_pkey PRIMARY KEY ("authorizationCodeId");
ALTER TABLE ONLY public.oauth_clients
    ADD CONSTRAINT oauth_clients_pkey PRIMARY KEY ("clientId");
ALTER TABLE ONLY public.oauth_consent_grants
    ADD CONSTRAINT oauth_consent_grants_pkey PRIMARY KEY ("consentGrantId");
ALTER TABLE ONLY public.oauth_pending_authorizations
    ADD CONSTRAINT oauth_pending_authorizations_pkey PRIMARY KEY ("pendingAuthorizationId");
ALTER TABLE ONLY public.oauth_refresh_tokens
    ADD CONSTRAINT oauth_refresh_tokens_pkey PRIMARY KEY ("refreshTokenId");
ALTER TABLE ONLY public.organization_first_owner_claims
    ADD CONSTRAINT organization_first_owner_claims_pkey PRIMARY KEY ("organizationId");
ALTER TABLE ONLY public.organization_vault_handovers
    ADD CONSTRAINT organization_vault_handovers_pkey PRIMARY KEY ("organizationId");
ALTER TABLE ONLY public.organization_vault_kek_retirements
    ADD CONSTRAINT organization_vault_kek_retirements_pkey PRIMARY KEY ("organizationId", "kekVersion");
ALTER TABLE ONLY public.organization_vault_operations
    ADD CONSTRAINT organization_vault_operations_pkey PRIMARY KEY ("operationId");
ALTER TABLE ONLY public.organization_vault_run_grants
    ADD CONSTRAINT organization_vault_run_grants_pkey PRIMARY KEY ("organizationId");
ALTER TABLE ONLY public.password_link_codes_pending
    ADD CONSTRAINT password_link_codes_pending_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.pending_run_cancel_events
    ADD CONSTRAINT pending_run_cancel_events_pkey PRIMARY KEY ("flowRunId");
ALTER TABLE ONLY public.assist_turn_leases
    ADD CONSTRAINT pk_assist_turn_leases PRIMARY KEY ("organizationId", "subjectId");
ALTER TABLE ONLY public.assist_undo_snapshots
    ADD CONSTRAINT pk_assist_undo_snapshots PRIMARY KEY ("conversationId");
ALTER TABLE ONLY public.assist_user_configs
    ADD CONSTRAINT pk_assist_user_configs PRIMARY KEY (id);
ALTER TABLE ONLY public.component_integration_minutes
    ADD CONSTRAINT pk_component_integration_minutes PRIMARY KEY ("componentName");
ALTER TABLE ONLY public.credit_limit_states
    ADD CONSTRAINT pk_credit_limit_states PRIMARY KEY ("organizationId");
ALTER TABLE ONLY public.dropped_llm_usage_records
    ADD CONSTRAINT pk_dropped_llm_usage_records PRIMARY KEY (id);
ALTER TABLE ONLY public.org_pro_service_configs
    ADD CONSTRAINT pk_org_pro_service_configs PRIMARY KEY ("organizationId");
ALTER TABLE ONLY public.pro_service_quote_settings
    ADD CONSTRAINT pk_pro_service_quote_settings PRIMARY KEY (id);
ALTER TABLE ONLY public.pro_service_quotes
    ADD CONSTRAINT pk_pro_service_quotes PRIMARY KEY (id);
ALTER TABLE ONLY public.refused_flow_compute
    ADD CONSTRAINT pk_refused_flow_compute PRIMARY KEY ("flowRunId");
ALTER TABLE ONLY public.template_installs
    ADD CONSTRAINT pk_template_installs PRIMARY KEY ("installId");
ALTER TABLE ONLY public.template_ratings
    ADD CONSTRAINT pk_template_ratings PRIMARY KEY ("ratingId");
ALTER TABLE ONLY public.template_reports
    ADD CONSTRAINT pk_template_reports PRIMARY KEY ("reportId");
ALTER TABLE ONLY public.tier_org_configs
    ADD CONSTRAINT pk_tier_org_configs PRIMARY KEY ("organizationId");
ALTER TABLE ONLY public.tier_routings
    ADD CONSTRAINT pk_tier_routings PRIMARY KEY (id);
ALTER TABLE ONLY public.unsent_usage
    ADD CONSTRAINT pk_unsent_usage PRIMARY KEY ("organizationId", "idempotencyKey");
ALTER TABLE ONLY public.platform_audit_logs
    ADD CONSTRAINT platform_audit_logs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.platform_event_logs
    ADD CONSTRAINT platform_event_logs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.platform_health_transitions
    ADD CONSTRAINT platform_health_transition_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.platform_settings
    ADD CONSTRAINT platform_settings_pkey PRIMARY KEY (key);
ALTER TABLE ONLY public.run_artifacts_default
    ADD CONSTRAINT run_artifact_default_pkey PRIMARY KEY ("runArtifactId", "createdAt");
ALTER TABLE ONLY public.run_artifacts_y2026m12
    ADD CONSTRAINT run_artifacts_y2026m12_pkey PRIMARY KEY ("runArtifactId", "createdAt");
ALTER TABLE ONLY public.run_artifacts_y2027m01
    ADD CONSTRAINT run_artifacts_y2027m01_pkey PRIMARY KEY ("runArtifactId", "createdAt");
ALTER TABLE ONLY public.run_artifacts_y2027m02
    ADD CONSTRAINT run_artifacts_y2027m02_pkey PRIMARY KEY ("runArtifactId", "createdAt");
ALTER TABLE ONLY public.secret_access_logs
    ADD CONSTRAINT secret_access_logs_pkey PRIMARY KEY ("accessLogId");
ALTER TABLE ONLY public.secret_value_purges
    ADD CONSTRAINT secret_value_purges_pkey PRIMARY KEY ("vaultPath");
ALTER TABLE ONLY public.slack_processed_events
    ADD CONSTRAINT slack_processed_events_pkey PRIMARY KEY ("triggerId", "eventId");
ALTER TABLE ONLY public.assist_user_configs
    ADD CONSTRAINT uq_assist_user_config_org_user UNIQUE ("organizationId", "userId");
ALTER TABLE ONLY public.billing_event_deliveries
    ADD CONSTRAINT uq_billing_event_delivery UNIQUE ("organizationId", "eventKey", "recipientKey");
ALTER TABLE ONLY public.conversations
    ADD CONSTRAINT uq_conversation_org_flow_session UNIQUE ("organizationId", "flowId", "sessionId");
ALTER TABLE ONLY public.dropped_llm_usage_records
    ADD CONSTRAINT uq_dropped_llm_usage_run_vertex_seq UNIQUE ("flowRunId", "vertexId", "dropSeq");
ALTER TABLE ONLY public.tier_routings
    ADD CONSTRAINT uq_tier_routings_tier_version UNIQUE ("tierKey", version);
ALTER TABLE ONLY runner_v1.step_sets
    ADD CONSTRAINT step_sets_pkey PRIMARY KEY ("stepSetId");
ALTER TABLE ONLY runner_v1.workers
    ADD CONSTRAINT workers_pkey PRIMARY KEY ("workerId");
CREATE INDEX "IDX_05e1926efd734e5a19efda7680" ON public.flow_versions USING btree ("organizationId");
CREATE INDEX "IDX_14fd238fb8fd758e4022a48669" ON public.flow_secret_bindings USING btree ("organizationId");
CREATE INDEX "IDX_1b476c1771d0790044cf7e6e88" ON public.template_categories USING btree ("templateId");
CREATE INDEX "IDX_1b7c8e48218dfe6fce78ea8ebe" ON public.templates USING btree ("organizationId");
CREATE INDEX "IDX_1c2642fd7d64c0f3b7d98abcab" ON public.connector_instances USING btree ("connectorId");
CREATE INDEX "IDX_20d6685d839579526051c07fea" ON public.template_categories USING btree ("categoryId");
CREATE INDEX "IDX_508b4bb4adc73c5408ddcbe94f" ON public.secret_access_logs USING btree ("secretRefId", "createdAt");
CREATE UNIQUE INDEX "IDX_6c32a021cc498e5e230a63a662" ON public.refresh_token_sessions USING btree ("jtiSha256");
CREATE INDEX "IDX_80741fe185f9aa1e8c457f221f" ON public.triggers USING btree ("organizationId");
CREATE INDEX "IDX_8506ca6b9fa9a493cd45c397f6" ON public.flows USING btree ("organizationId");
CREATE UNIQUE INDEX "IDX_8a709db0f8de7bf896ca9c587f" ON public.permissions USING btree ("permissionENUM");
CREATE UNIQUE INDEX "IDX_963693341bd612aa01ddf3a4b6" ON public.organizations USING btree (slug);
CREATE INDEX "IDX_a1dbe370ab2edff6b503dc5e4c" ON public.secret_refs USING btree ("organizationId");
CREATE INDEX "IDX_agent_secret_deliveries_agent_created" ON public.agent_secret_deliveries USING btree ("agentId", "createdAt");
CREATE INDEX "IDX_agents_org_status" ON public.agents USING btree ("organizationId", status);
CREATE INDEX "IDX_agents_status" ON public.agents USING btree (status);
CREATE INDEX "IDX_alerts_org_createdAt" ON public.alerts USING btree ("organizationId", "createdAt" DESC);
CREATE INDEX "IDX_alerts_sourceId" ON public.alerts USING btree ("sourceId");
CREATE INDEX "IDX_b633f6ed4d2699ffd1ad8789d5" ON public.connector_instances USING btree ("organizationId");
CREATE INDEX "IDX_c6f8e67f6483a76b9cb51a5daf" ON public.role_memberships USING btree ("userId", "organizationId");
CREATE INDEX "IDX_connector_instance_usages_connectorInstanceId" ON public.connector_instance_usages USING btree ("connectorInstanceId");
CREATE INDEX "IDX_connector_instance_usages_flowId" ON public.connector_instance_usages USING btree ("flowId");
CREATE INDEX "IDX_connector_instances_secretRefId" ON public.connector_instances USING btree ("secretRefId");
CREATE UNIQUE INDEX "IDX_connector_oauth_apps_vendor" ON public.connector_oauth_apps USING btree (vendor);
CREATE INDEX "IDX_crl_organization_id" ON public.connector_rate_limits USING btree ("organizationId");
CREATE INDEX "IDX_crl_vendor" ON public.connector_rate_limits USING btree (vendor);
CREATE INDEX "IDX_d1166810b742b4c9bc90b87f61" ON public.org_vault_recovery_shares USING btree ("organizationId", "shareIndex");
CREATE INDEX "IDX_d63d203aeeae77959d5df83a74" ON public.templates USING btree ("createdBy");
CREATE INDEX "IDX_e4ee1263a837cfe8210e0b7c4f" ON public.secret_access_logs USING btree ("organizationId", "createdAt");
CREATE INDEX "IDX_f221fe8206fd323ccf7d2d30aa" ON public.flows USING btree ("basedOnTemplateId");
CREATE INDEX "IDX_fb69fc5cdf3d7351b17eb5e906" ON public.categories USING btree ("createdBy");
CREATE INDEX "IDX_flow_diagnoses_org_flow_created" ON public.flow_diagnoses USING btree ("organizationId", "flowId", "createdDate");
CREATE INDEX "IDX_flow_diagnoses_org_run" ON public.flow_diagnoses USING btree ("organizationId", "flowRunId");
CREATE INDEX "IDX_flow_run_vertex_results_componentId_status_createdAt" ON ONLY public.flow_run_vertex_results USING btree ("componentId", status, "createdAt");
CREATE INDEX "IDX_flow_run_vertex_results_flowRunId_eventSeq" ON ONLY public.flow_run_vertex_results USING btree ("flowRunId", "eventSeq");
CREATE INDEX "IDX_flow_run_vertex_results_organizationId_createdAt" ON ONLY public.flow_run_vertex_results USING btree ("organizationId", "createdAt");
CREATE INDEX "IDX_flow_run_vertex_results_vendor_calls" ON ONLY public.flow_run_vertex_results USING btree ("createdAt") WHERE (vendor <> ALL (ARRAY['core'::text, 'kineticflux'::text]));
CREATE INDEX "IDX_flow_run_vertex_results_vendor_failures" ON ONLY public.flow_run_vertex_results USING btree ("createdAt") WHERE ((vendor <> ALL (ARRAY['core'::text, 'kineticflux'::text])) AND (status = ANY (ARRAY['FAILED'::public.vertex_result_status_enum, 'FAILED_HANDLED'::public.vertex_result_status_enum, 'TIMED_OUT'::public.vertex_result_status_enum])));
CREATE INDEX "IDX_flow_runs_executionTargetAgentId" ON ONLY public.flow_runs USING btree ("executionTargetAgentId");
CREATE INDEX "IDX_flow_runs_flowVersionId" ON ONLY public.flow_runs USING btree ("flowVersionId");
CREATE INDEX "IDX_flow_runs_org_root" ON ONLY public.flow_runs USING btree ("organizationId", "rootFlowRunId");
CREATE INDEX "IDX_flow_runs_org_status" ON ONLY public.flow_runs USING btree ("organizationId", status);
CREATE INDEX "IDX_flow_runs_parentFlowRunId" ON ONLY public.flow_runs USING btree ("parentFlowRunId");
CREATE INDEX "IDX_flow_runs_status_enqueued" ON ONLY public.flow_runs USING btree (status, "enqueuedAt");
CREATE INDEX "IDX_flow_runs_status_heartbeat" ON ONLY public.flow_runs USING btree (status, "heartbeatAt");
CREATE INDEX "IDX_flows_agent" ON public.flows USING btree ("executionTargetAgentId");
CREATE INDEX "IDX_flows_deletedDate" ON public.flows USING btree ("deletedDate") WHERE ("deletedDate" IS NOT NULL);
CREATE INDEX "IDX_organization_vault_operations_organizationId_startedAt" ON public.organization_vault_operations USING btree ("organizationId", "startedAt");
CREATE INDEX "IDX_password_link_codes_pending_userId" ON public.password_link_codes_pending USING btree ("userId");
CREATE INDEX "IDX_pending_run_cancel_events_organizationId" ON public.pending_run_cancel_events USING btree ("organizationId");
CREATE INDEX "IDX_run_artifact_flowRunId" ON ONLY public.run_artifacts USING btree ("flowRunId");
CREATE INDEX "IDX_runners_active_heartbeat" ON public.runners USING btree (active, "lastHeartbeatAt");
CREATE INDEX "IDX_runners_hostname" ON public.runners USING btree (hostname);
CREATE INDEX "IDX_secret_access_logs_actor_of_run" ON public.secret_access_logs USING btree ("actorId") WHERE ("flowRunId" IS NOT NULL);
CREATE INDEX "IDX_secret_value_purges_destroyAfter" ON public.secret_value_purges USING btree ("destroyAfter");
CREATE INDEX "IDX_secret_value_purges_organizationId" ON public.secret_value_purges USING btree ("organizationId");
CREATE INDEX "IDX_template_reports_organizationId" ON public.template_reports USING btree ("organizationId");
CREATE INDEX "IDX_templates_active_name" ON public.templates USING btree (name) WHERE (("deletedDate" IS NULL) AND (status = 'ACTIVE'::public.templates_status_enum));
CREATE INDEX "IDX_triggers_pollingSecretRefId" ON public.triggers USING btree ("pollingSecretRefId");
CREATE INDEX "IDX_triggers_signingSecretRefId" ON public.triggers USING btree ("signingSecretRefId");
CREATE INDEX "IX_connector_instance_usages_org_instance" ON public.connector_instance_usages USING btree ("organizationId", "connectorInstanceId");
CREATE INDEX "IX_connector_instances_org_connector" ON public.connector_instances USING btree ("organizationId", "connectorId");
CREATE INDEX "IX_flow_dependency_edges_org_source" ON public.flow_dependency_edges USING btree ("organizationId", "sourceType", "sourceId");
CREATE INDEX "IX_flow_dependency_edges_org_target" ON public.flow_dependency_edges USING btree ("organizationId", "targetType", "targetId");
CREATE INDEX "IX_flow_dependency_edges_sourceId" ON public.flow_dependency_edges USING btree ("sourceId");
CREATE INDEX "IX_flow_secret_bindings_flowVersion" ON public.flow_secret_bindings USING btree ("flowVersionId");
CREATE INDEX "IX_flow_secret_bindings_secretRef_flow" ON public.flow_secret_bindings USING btree ("secretRefId", "flowId");
CREATE INDEX "IX_trigger_poll_cursors_organizationId" ON public.trigger_poll_cursors USING btree ("organizationId");
CREATE INDEX "IX_triggers_flow" ON public.triggers USING btree ("flowId");
CREATE INDEX "IX_triggers_kind_enabled_nextfire" ON public.triggers USING btree (kind, enabled, "nextFireAt") WHERE (kind = 'SCHEDULE'::public.triggers_kind_enum);
CREATE INDEX "IX_triggers_org_kind" ON public.triggers USING btree ("organizationId", kind);
CREATE INDEX "IX_webhook_deliveries_direction_result_received" ON public.webhook_deliveries USING btree (direction, result, "receivedAt" DESC);
CREATE INDEX "IX_webhook_deliveries_org_received" ON public.webhook_deliveries USING btree ("organizationId", "receivedAt");
CREATE INDEX "IX_webhook_deliveries_received" ON public.webhook_deliveries USING btree ("receivedAt");
CREATE INDEX "IX_webhook_deliveries_trigger_received" ON public.webhook_deliveries USING btree ("triggerId", "receivedAt");
CREATE INDEX "IX_webhook_deliveries_trigger_verified" ON public.webhook_deliveries USING btree ("triggerId", "receivedAt", "webhookDeliveryId") WHERE verified;
CREATE UNIQUE INDEX "UQ_agents_org_active_pending" ON public.agents USING btree ("organizationId") WHERE (status = ANY (ARRAY['ACTIVE'::public.agent_status_enum, 'PENDING_REGISTRATION'::public.agent_status_enum]));
CREATE UNIQUE INDEX "UQ_connector_instance_usages_version_vertex_instance" ON public.connector_instance_usages USING btree ("flowVersionId", "vertexId", "connectorInstanceId");
CREATE UNIQUE INDEX "UQ_crl_global_default" ON public.connector_rate_limits USING btree ("connectorId", "limitName") WHERE ("organizationId" IS NULL);
CREATE UNIQUE INDEX "UQ_crl_per_org" ON public.connector_rate_limits USING btree ("connectorId", "limitName", "organizationId") WHERE ("organizationId" IS NOT NULL);
CREATE UNIQUE INDEX "UQ_flow_dependency_edges_identity_no_vertex" ON public.flow_dependency_edges USING btree ("organizationId", "sourceId", "targetId", "edgeKind") WHERE ("sourceVertexId" IS NULL);
CREATE UNIQUE INDEX "UQ_flow_dependency_edges_identity_vertex" ON public.flow_dependency_edges USING btree ("organizationId", "sourceId", "targetId", "edgeKind", "sourceVertexId") WHERE ("sourceVertexId" IS NOT NULL);
CREATE UNIQUE INDEX "UQ_pro_service_quotes_flow_active" ON public.pro_service_quotes USING btree ("flowId") WHERE (status <> 'CLOSED'::public.quote_status_enum);
CREATE UNIQUE INDEX "UQ_role_memberships_active_user_role_org" ON public.role_memberships USING btree ("userId", "roleId", "organizationId") WHERE ("isActive" = true);
CREATE UNIQUE INDEX "UQ_role_memberships_active_user_role_platform" ON public.role_memberships USING btree ("userId", "roleId") WHERE (("organizationId" IS NULL) AND ("isActive" = true));
CREATE UNIQUE INDEX "UQ_roles_roleENUM" ON public.roles USING btree ("roleENUM");
CREATE UNIQUE INDEX "UQ_secret_refs_org_name" ON public.secret_refs USING btree ("organizationId", name) WHERE ("isActive" = true);
CREATE UNIQUE INDEX "UQ_users_emailOrUserName" ON public.users USING btree (lower(("emailOrUserName")::text));
CREATE UNIQUE INDEX "UQ_webhook_deliveries_trigger_bodyHash_accepted" ON public.webhook_deliveries USING btree ("triggerId", "bodyHash") WHERE ((result = 'ACCEPTED'::public.webhook_deliveries_result_enum) AND ("triggerId" IS NOT NULL) AND ("bodyHash" IS NOT NULL));
CREATE UNIQUE INDEX "UQ_webhook_deliveries_trigger_vendorEvent_accepted" ON public.webhook_deliveries USING btree ("triggerId", "vendorEventId") WHERE ((result = 'ACCEPTED'::public.webhook_deliveries_result_enum) AND ("triggerId" IS NOT NULL) AND ("vendorEventId" IS NOT NULL));
CREATE UNIQUE INDEX assist_conversations_active_per_flow ON public.assist_conversations USING btree ("organizationId", "flowId") WHERE (("flowId" IS NOT NULL) AND (archived = false));
CREATE INDEX assist_conversations_org_owner_recent ON public.assist_conversations USING btree ("organizationId", "ownerUserId", "updatedAt", id) WHERE (((kind)::text = 'ORG'::text) AND (archived = false) AND ("deletedAt" IS NULL));
CREATE INDEX assist_messages_by_conversation ON public.assist_messages USING btree ("conversationId", "createdAt");
CREATE INDEX idx_flow_run_vertex_result_run_vertex_iter ON ONLY public.flow_run_vertex_results USING btree ("flowRunId", "vertexId", "iterationIndex");
CREATE INDEX "flow_run_vertex_results_defau_flowRunId_vertexId_iterationI_idx" ON public.flow_run_vertex_results_default USING btree ("flowRunId", "vertexId", "iterationIndex");
CREATE INDEX idx_flow_run_vertex_result_run_vertex_path ON ONLY public.flow_run_vertex_results USING btree ("flowRunId", "vertexId", "loopIterationPath");
CREATE INDEX "flow_run_vertex_results_defau_flowRunId_vertexId_loopIterat_idx" ON public.flow_run_vertex_results_default USING btree ("flowRunId", "vertexId", "loopIterationPath");
CREATE INDEX "flow_run_vertex_results_defaul_componentId_status_createdAt_idx" ON public.flow_run_vertex_results_default USING btree ("componentId", status, "createdAt");
CREATE INDEX "flow_run_vertex_results_default_flowRunId_eventSeq_idx" ON public.flow_run_vertex_results_default USING btree ("flowRunId", "eventSeq");
CREATE INDEX "flow_run_vertex_results_default_organizationId_createdAt_idx" ON public.flow_run_vertex_results_default USING btree ("organizationId", "createdAt");
CREATE INDEX idx_frvr_usage_event_id_null ON ONLY public.flow_run_vertex_results USING btree ("createdAt", "flowRunVertexResultId") WHERE (("usageEventId" IS NULL) AND (("inputTokens" + "outputTokens") > 0));
CREATE INDEX flow_run_vertex_results_default_usage_retry ON public.flow_run_vertex_results_default USING btree ("createdAt", "flowRunVertexResultId") WHERE (("usageEventId" IS NULL) AND (("inputTokens" + "outputTokens") > 0));
CREATE INDEX flow_run_vertex_results_default_vcalls ON public.flow_run_vertex_results_default USING btree ("createdAt") WHERE (vendor <> ALL (ARRAY['core'::text, 'kineticflux'::text]));
CREATE INDEX flow_run_vertex_results_default_vfailures ON public.flow_run_vertex_results_default USING btree ("createdAt") WHERE ((vendor <> ALL (ARRAY['core'::text, 'kineticflux'::text])) AND (status = ANY (ARRAY['FAILED'::public.vertex_result_status_enum, 'FAILED_HANDLED'::public.vertex_result_status_enum, 'TIMED_OUT'::public.vertex_result_status_enum])));
CREATE INDEX "flow_run_vertex_results_y2026_createdAt_flowRunVertexResult_idx" ON public.flow_run_vertex_results_y2026m12 USING btree ("createdAt", "flowRunVertexResultId") WHERE (("usageEventId" IS NULL) AND (("inputTokens" + "outputTokens") > 0));
CREATE INDEX "flow_run_vertex_results_y2026_flowRunId_vertexId_iterationI_idx" ON public.flow_run_vertex_results_y2026m12 USING btree ("flowRunId", "vertexId", "iterationIndex");
CREATE INDEX "flow_run_vertex_results_y2026_flowRunId_vertexId_loopIterat_idx" ON public.flow_run_vertex_results_y2026m12 USING btree ("flowRunId", "vertexId", "loopIterationPath");
CREATE INDEX "flow_run_vertex_results_y2026m12_createdAt_idx" ON public.flow_run_vertex_results_y2026m12 USING btree ("createdAt") WHERE (vendor <> ALL (ARRAY['core'::text, 'kineticflux'::text]));
CREATE INDEX "flow_run_vertex_results_y2026m12_createdAt_idx1" ON public.flow_run_vertex_results_y2026m12 USING btree ("createdAt") WHERE ((vendor <> ALL (ARRAY['core'::text, 'kineticflux'::text])) AND (status = ANY (ARRAY['FAILED'::public.vertex_result_status_enum, 'FAILED_HANDLED'::public.vertex_result_status_enum, 'TIMED_OUT'::public.vertex_result_status_enum])));
CREATE INDEX "flow_run_vertex_results_y2026m12_flowRunId_eventSeq_idx" ON public.flow_run_vertex_results_y2026m12 USING btree ("flowRunId", "eventSeq");
CREATE INDEX "flow_run_vertex_results_y2026m12_organizationId_createdAt_idx" ON public.flow_run_vertex_results_y2026m12 USING btree ("organizationId", "createdAt");
CREATE INDEX "flow_run_vertex_results_y2026m_componentId_status_createdAt_idx" ON public.flow_run_vertex_results_y2026m12 USING btree ("componentId", status, "createdAt");
CREATE INDEX "flow_run_vertex_results_y2027_componentId_status_createdAt_idx1" ON public.flow_run_vertex_results_y2027m02 USING btree ("componentId", status, "createdAt");
CREATE INDEX "flow_run_vertex_results_y2027_createdAt_flowRunVertexResul_idx1" ON public.flow_run_vertex_results_y2027m02 USING btree ("createdAt", "flowRunVertexResultId") WHERE (("usageEventId" IS NULL) AND (("inputTokens" + "outputTokens") > 0));
CREATE INDEX "flow_run_vertex_results_y2027_createdAt_flowRunVertexResult_idx" ON public.flow_run_vertex_results_y2027m01 USING btree ("createdAt", "flowRunVertexResultId") WHERE (("usageEventId" IS NULL) AND (("inputTokens" + "outputTokens") > 0));
CREATE INDEX "flow_run_vertex_results_y2027_flowRunId_vertexId_iterationI_idx" ON public.flow_run_vertex_results_y2027m01 USING btree ("flowRunId", "vertexId", "iterationIndex");
CREATE INDEX "flow_run_vertex_results_y2027_flowRunId_vertexId_iteration_idx1" ON public.flow_run_vertex_results_y2027m02 USING btree ("flowRunId", "vertexId", "iterationIndex");
CREATE INDEX "flow_run_vertex_results_y2027_flowRunId_vertexId_loopItera_idx1" ON public.flow_run_vertex_results_y2027m02 USING btree ("flowRunId", "vertexId", "loopIterationPath");
CREATE INDEX "flow_run_vertex_results_y2027_flowRunId_vertexId_loopIterat_idx" ON public.flow_run_vertex_results_y2027m01 USING btree ("flowRunId", "vertexId", "loopIterationPath");
CREATE INDEX "flow_run_vertex_results_y2027m01_createdAt_idx" ON public.flow_run_vertex_results_y2027m01 USING btree ("createdAt") WHERE (vendor <> ALL (ARRAY['core'::text, 'kineticflux'::text]));
CREATE INDEX "flow_run_vertex_results_y2027m01_createdAt_idx1" ON public.flow_run_vertex_results_y2027m01 USING btree ("createdAt") WHERE ((vendor <> ALL (ARRAY['core'::text, 'kineticflux'::text])) AND (status = ANY (ARRAY['FAILED'::public.vertex_result_status_enum, 'FAILED_HANDLED'::public.vertex_result_status_enum, 'TIMED_OUT'::public.vertex_result_status_enum])));
CREATE INDEX "flow_run_vertex_results_y2027m01_flowRunId_eventSeq_idx" ON public.flow_run_vertex_results_y2027m01 USING btree ("flowRunId", "eventSeq");
CREATE INDEX "flow_run_vertex_results_y2027m01_organizationId_createdAt_idx" ON public.flow_run_vertex_results_y2027m01 USING btree ("organizationId", "createdAt");
CREATE INDEX "flow_run_vertex_results_y2027m02_createdAt_idx" ON public.flow_run_vertex_results_y2027m02 USING btree ("createdAt") WHERE (vendor <> ALL (ARRAY['core'::text, 'kineticflux'::text]));
CREATE INDEX "flow_run_vertex_results_y2027m02_createdAt_idx1" ON public.flow_run_vertex_results_y2027m02 USING btree ("createdAt") WHERE ((vendor <> ALL (ARRAY['core'::text, 'kineticflux'::text])) AND (status = ANY (ARRAY['FAILED'::public.vertex_result_status_enum, 'FAILED_HANDLED'::public.vertex_result_status_enum, 'TIMED_OUT'::public.vertex_result_status_enum])));
CREATE INDEX "flow_run_vertex_results_y2027m02_flowRunId_eventSeq_idx" ON public.flow_run_vertex_results_y2027m02 USING btree ("flowRunId", "eventSeq");
CREATE INDEX "flow_run_vertex_results_y2027m02_organizationId_createdAt_idx" ON public.flow_run_vertex_results_y2027m02 USING btree ("organizationId", "createdAt");
CREATE INDEX "flow_run_vertex_results_y2027m_componentId_status_createdAt_idx" ON public.flow_run_vertex_results_y2027m01 USING btree ("componentId", status, "createdAt");
CREATE INDEX flow_runs_failed_recent_idx ON ONLY public.flow_runs USING btree (COALESCE("finishedAt", "updatedDate") DESC) WHERE (status = 'FAILED'::public.run_status_enum);
CREATE INDEX flow_runs_default_coalesce_idx ON public.flow_runs_default USING btree (COALESCE("finishedAt", "updatedDate") DESC) WHERE (status = 'FAILED'::public.run_status_enum);
CREATE INDEX idx_flow_runs_compute_uncharged_waiting ON ONLY public.flow_runs USING btree ("finishedAt") WHERE (("computeChargedAt" IS NULL) AND ("startedAt" IS NULL) AND ("computeAttempts" IS NOT NULL));
CREATE INDEX flow_runs_default_cwaiting ON public.flow_runs_default USING btree ("finishedAt") WHERE (("computeChargedAt" IS NULL) AND ("startedAt" IS NULL) AND ("computeAttempts" IS NOT NULL));
CREATE INDEX "flow_runs_default_executionTargetAgentId_idx" ON public.flow_runs_default USING btree ("executionTargetAgentId");
CREATE INDEX idx_flow_runs_compute_uncharged ON ONLY public.flow_runs USING btree ("finishedAt") WHERE (("computeChargedAt" IS NULL) AND ("startedAt" IS NOT NULL));
CREATE INDEX "flow_runs_default_finishedAt_idx" ON public.flow_runs_default USING btree ("finishedAt") WHERE (("computeChargedAt" IS NULL) AND ("startedAt" IS NOT NULL));
CREATE INDEX "flow_runs_default_flowVersionId_idx" ON public.flow_runs_default USING btree ("flowVersionId");
CREATE INDEX idx_flow_runs_lost ON ONLY public.flow_runs USING btree ("flowId", "enqueuedAt") WHERE ("computeAttempts" @> '[{"lost": true}]'::jsonb);
CREATE INDEX flow_runs_default_lost ON public.flow_runs_default USING btree ("flowId", "enqueuedAt") WHERE ("computeAttempts" @> '[{"lost": true}]'::jsonb);
CREATE INDEX idx_flow_runs_mcp_server ON ONLY public.flow_runs USING btree ("mcpServerId");
CREATE INDEX "flow_runs_default_mcpServerId_idx" ON public.flow_runs_default USING btree ("mcpServerId");
CREATE INDEX "flow_runs_default_organizationId_rootFlowRunId_idx" ON public.flow_runs_default USING btree ("organizationId", "rootFlowRunId");
CREATE INDEX "flow_runs_default_organizationId_status_idx" ON public.flow_runs_default USING btree ("organizationId", status);
CREATE INDEX idx_flow_runs_org_lost ON ONLY public.flow_runs USING btree ("organizationId", "enqueuedAt") WHERE ("computeAttempts" @> '[{"lost": true}]'::jsonb);
CREATE INDEX flow_runs_default_orglost ON public.flow_runs_default USING btree ("organizationId", "enqueuedAt") WHERE ("computeAttempts" @> '[{"lost": true}]'::jsonb);
CREATE INDEX idx_flow_runs_org_running ON ONLY public.flow_runs USING btree ("organizationId") WHERE ((status = 'RUNNING'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL));
CREATE INDEX flow_runs_default_orgrun ON public.flow_runs_default USING btree ("organizationId") WHERE ((status = 'RUNNING'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL));
CREATE INDEX "flow_runs_default_parentFlowRunId_idx" ON public.flow_runs_default USING btree ("parentFlowRunId");
CREATE INDEX idx_flow_runs_queue ON ONLY public.flow_runs USING btree ("priorityTier", "organizationId", COALESCE("retryAvailableAt", "enqueuedAt")) WHERE ((status = 'QUEUED'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL) AND ("stepSetId" IS NOT NULL));
CREATE INDEX flow_runs_default_queue ON public.flow_runs_default USING btree ("priorityTier", "organizationId", COALESCE("retryAvailableAt", "enqueuedAt")) WHERE ((status = 'QUEUED'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL) AND ("stepSetId" IS NOT NULL));
CREATE INDEX idx_flow_runs_queue_flows ON ONLY public.flow_runs USING btree ("priorityTier", "organizationId", ((attempt > 1)), "flowId", "stepSetId", COALESCE("retryAvailableAt", "enqueuedAt")) WHERE ((status = 'QUEUED'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL) AND ("stepSetId" IS NOT NULL));
CREATE INDEX flow_runs_default_queuef ON public.flow_runs_default USING btree ("priorityTier", "organizationId", ((attempt > 1)), "flowId", "stepSetId", COALESCE("retryAvailableAt", "enqueuedAt")) WHERE ((status = 'QUEUED'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL) AND ("stepSetId" IS NOT NULL));
CREATE INDEX "ix_flow_runs_sessionId" ON ONLY public.flow_runs USING btree ("sessionId");
CREATE INDEX "flow_runs_default_sessionId_idx" ON public.flow_runs_default USING btree ("sessionId");
CREATE INDEX "flow_runs_default_status_enqueuedAt_idx" ON public.flow_runs_default USING btree (status, "enqueuedAt");
CREATE INDEX "flow_runs_default_status_heartbeatAt_idx" ON public.flow_runs_default USING btree (status, "heartbeatAt");
CREATE INDEX flow_runs_y2026m12_coalesce_idx ON public.flow_runs_y2026m12 USING btree (COALESCE("finishedAt", "updatedDate") DESC) WHERE (status = 'FAILED'::public.run_status_enum);
CREATE INDEX "flow_runs_y2026m12_executionTargetAgentId_idx" ON public.flow_runs_y2026m12 USING btree ("executionTargetAgentId");
CREATE INDEX "flow_runs_y2026m12_finishedAt_idx" ON public.flow_runs_y2026m12 USING btree ("finishedAt") WHERE (("computeChargedAt" IS NULL) AND ("startedAt" IS NOT NULL));
CREATE INDEX "flow_runs_y2026m12_finishedAt_idx1" ON public.flow_runs_y2026m12 USING btree ("finishedAt") WHERE (("computeChargedAt" IS NULL) AND ("startedAt" IS NULL) AND ("computeAttempts" IS NOT NULL));
CREATE INDEX "flow_runs_y2026m12_flowId_enqueuedAt_idx" ON public.flow_runs_y2026m12 USING btree ("flowId", "enqueuedAt") WHERE ("computeAttempts" @> '[{"lost": true}]'::jsonb);
CREATE INDEX "flow_runs_y2026m12_flowVersionId_idx" ON public.flow_runs_y2026m12 USING btree ("flowVersionId");
CREATE INDEX "flow_runs_y2026m12_mcpServerId_idx" ON public.flow_runs_y2026m12 USING btree ("mcpServerId");
CREATE INDEX ix_flow_runs_org_enqueued ON ONLY public.flow_runs USING btree ("organizationId", "enqueuedAt" DESC);
CREATE INDEX "flow_runs_y2026m12_organizationId_enqueuedAt_idx" ON public.flow_runs_y2026m12 USING btree ("organizationId", "enqueuedAt" DESC);
CREATE INDEX "flow_runs_y2026m12_organizationId_enqueuedAt_idx1" ON public.flow_runs_y2026m12 USING btree ("organizationId", "enqueuedAt") WHERE ("computeAttempts" @> '[{"lost": true}]'::jsonb);
CREATE INDEX ix_flow_runs_org_flow_enqueued ON ONLY public.flow_runs USING btree ("organizationId", "flowId", "enqueuedAt" DESC);
CREATE INDEX "flow_runs_y2026m12_organizationId_flowId_enqueuedAt_idx" ON public.flow_runs_y2026m12 USING btree ("organizationId", "flowId", "enqueuedAt" DESC);
CREATE INDEX ix_flow_runs_org_flow_status_enqueued ON ONLY public.flow_runs USING btree ("organizationId", "flowId", status, "enqueuedAt" DESC);
CREATE INDEX "flow_runs_y2026m12_organizationId_flowId_status_enqueuedAt_idx" ON public.flow_runs_y2026m12 USING btree ("organizationId", "flowId", status, "enqueuedAt" DESC);
CREATE INDEX ix_flow_runs_org_flow_status_finished ON ONLY public.flow_runs USING btree ("organizationId", "flowId", status, "finishedAt" DESC);
CREATE INDEX "flow_runs_y2026m12_organizationId_flowId_status_finishedAt_idx" ON public.flow_runs_y2026m12 USING btree ("organizationId", "flowId", status, "finishedAt" DESC);
CREATE INDEX "flow_runs_y2026m12_organizationId_idx" ON public.flow_runs_y2026m12 USING btree ("organizationId") WHERE ((status = 'RUNNING'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL));
CREATE INDEX "flow_runs_y2026m12_organizationId_rootFlowRunId_idx" ON public.flow_runs_y2026m12 USING btree ("organizationId", "rootFlowRunId");
CREATE INDEX "flow_runs_y2026m12_organizationId_status_idx" ON public.flow_runs_y2026m12 USING btree ("organizationId", status);
CREATE INDEX "flow_runs_y2026m12_parentFlowRunId_idx" ON public.flow_runs_y2026m12 USING btree ("parentFlowRunId");
CREATE INDEX "flow_runs_y2026m12_priorityTier_organizationId_coalesce_idx" ON public.flow_runs_y2026m12 USING btree ("priorityTier", "organizationId", COALESCE("retryAvailableAt", "enqueuedAt")) WHERE ((status = 'QUEUED'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL) AND ("stepSetId" IS NOT NULL));
CREATE INDEX "flow_runs_y2026m12_priorityTier_organizationId_expr_flowId__idx" ON public.flow_runs_y2026m12 USING btree ("priorityTier", "organizationId", ((attempt > 1)), "flowId", "stepSetId", COALESCE("retryAvailableAt", "enqueuedAt")) WHERE ((status = 'QUEUED'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL) AND ("stepSetId" IS NOT NULL));
CREATE INDEX "flow_runs_y2026m12_sessionId_idx" ON public.flow_runs_y2026m12 USING btree ("sessionId");
CREATE INDEX "flow_runs_y2026m12_status_enqueuedAt_idx" ON public.flow_runs_y2026m12 USING btree (status, "enqueuedAt");
CREATE INDEX "flow_runs_y2026m12_status_heartbeatAt_idx" ON public.flow_runs_y2026m12 USING btree (status, "heartbeatAt");
CREATE INDEX flow_runs_y2027m01_coalesce_idx ON public.flow_runs_y2027m01 USING btree (COALESCE("finishedAt", "updatedDate") DESC) WHERE (status = 'FAILED'::public.run_status_enum);
CREATE INDEX "flow_runs_y2027m01_executionTargetAgentId_idx" ON public.flow_runs_y2027m01 USING btree ("executionTargetAgentId");
CREATE INDEX "flow_runs_y2027m01_finishedAt_idx" ON public.flow_runs_y2027m01 USING btree ("finishedAt") WHERE (("computeChargedAt" IS NULL) AND ("startedAt" IS NOT NULL));
CREATE INDEX "flow_runs_y2027m01_finishedAt_idx1" ON public.flow_runs_y2027m01 USING btree ("finishedAt") WHERE (("computeChargedAt" IS NULL) AND ("startedAt" IS NULL) AND ("computeAttempts" IS NOT NULL));
CREATE INDEX "flow_runs_y2027m01_flowId_enqueuedAt_idx" ON public.flow_runs_y2027m01 USING btree ("flowId", "enqueuedAt") WHERE ("computeAttempts" @> '[{"lost": true}]'::jsonb);
CREATE INDEX "flow_runs_y2027m01_flowVersionId_idx" ON public.flow_runs_y2027m01 USING btree ("flowVersionId");
CREATE INDEX "flow_runs_y2027m01_mcpServerId_idx" ON public.flow_runs_y2027m01 USING btree ("mcpServerId");
CREATE INDEX "flow_runs_y2027m01_organizationId_enqueuedAt_idx" ON public.flow_runs_y2027m01 USING btree ("organizationId", "enqueuedAt" DESC);
CREATE INDEX "flow_runs_y2027m01_organizationId_enqueuedAt_idx1" ON public.flow_runs_y2027m01 USING btree ("organizationId", "enqueuedAt") WHERE ("computeAttempts" @> '[{"lost": true}]'::jsonb);
CREATE INDEX "flow_runs_y2027m01_organizationId_flowId_enqueuedAt_idx" ON public.flow_runs_y2027m01 USING btree ("organizationId", "flowId", "enqueuedAt" DESC);
CREATE INDEX "flow_runs_y2027m01_organizationId_flowId_status_enqueuedAt_idx" ON public.flow_runs_y2027m01 USING btree ("organizationId", "flowId", status, "enqueuedAt" DESC);
CREATE INDEX "flow_runs_y2027m01_organizationId_flowId_status_finishedAt_idx" ON public.flow_runs_y2027m01 USING btree ("organizationId", "flowId", status, "finishedAt" DESC);
CREATE INDEX "flow_runs_y2027m01_organizationId_idx" ON public.flow_runs_y2027m01 USING btree ("organizationId") WHERE ((status = 'RUNNING'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL));
CREATE INDEX "flow_runs_y2027m01_organizationId_rootFlowRunId_idx" ON public.flow_runs_y2027m01 USING btree ("organizationId", "rootFlowRunId");
CREATE INDEX "flow_runs_y2027m01_organizationId_status_idx" ON public.flow_runs_y2027m01 USING btree ("organizationId", status);
CREATE INDEX "flow_runs_y2027m01_parentFlowRunId_idx" ON public.flow_runs_y2027m01 USING btree ("parentFlowRunId");
CREATE INDEX "flow_runs_y2027m01_priorityTier_organizationId_coalesce_idx" ON public.flow_runs_y2027m01 USING btree ("priorityTier", "organizationId", COALESCE("retryAvailableAt", "enqueuedAt")) WHERE ((status = 'QUEUED'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL) AND ("stepSetId" IS NOT NULL));
CREATE INDEX "flow_runs_y2027m01_priorityTier_organizationId_expr_flowId__idx" ON public.flow_runs_y2027m01 USING btree ("priorityTier", "organizationId", ((attempt > 1)), "flowId", "stepSetId", COALESCE("retryAvailableAt", "enqueuedAt")) WHERE ((status = 'QUEUED'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL) AND ("stepSetId" IS NOT NULL));
CREATE INDEX "flow_runs_y2027m01_sessionId_idx" ON public.flow_runs_y2027m01 USING btree ("sessionId");
CREATE INDEX "flow_runs_y2027m01_status_enqueuedAt_idx" ON public.flow_runs_y2027m01 USING btree (status, "enqueuedAt");
CREATE INDEX "flow_runs_y2027m01_status_heartbeatAt_idx" ON public.flow_runs_y2027m01 USING btree (status, "heartbeatAt");
CREATE INDEX flow_runs_y2027m02_coalesce_idx ON public.flow_runs_y2027m02 USING btree (COALESCE("finishedAt", "updatedDate") DESC) WHERE (status = 'FAILED'::public.run_status_enum);
CREATE INDEX "flow_runs_y2027m02_executionTargetAgentId_idx" ON public.flow_runs_y2027m02 USING btree ("executionTargetAgentId");
CREATE INDEX "flow_runs_y2027m02_finishedAt_idx" ON public.flow_runs_y2027m02 USING btree ("finishedAt") WHERE (("computeChargedAt" IS NULL) AND ("startedAt" IS NOT NULL));
CREATE INDEX "flow_runs_y2027m02_finishedAt_idx1" ON public.flow_runs_y2027m02 USING btree ("finishedAt") WHERE (("computeChargedAt" IS NULL) AND ("startedAt" IS NULL) AND ("computeAttempts" IS NOT NULL));
CREATE INDEX "flow_runs_y2027m02_flowId_enqueuedAt_idx" ON public.flow_runs_y2027m02 USING btree ("flowId", "enqueuedAt") WHERE ("computeAttempts" @> '[{"lost": true}]'::jsonb);
CREATE INDEX "flow_runs_y2027m02_flowVersionId_idx" ON public.flow_runs_y2027m02 USING btree ("flowVersionId");
CREATE INDEX "flow_runs_y2027m02_mcpServerId_idx" ON public.flow_runs_y2027m02 USING btree ("mcpServerId");
CREATE INDEX "flow_runs_y2027m02_organizationId_enqueuedAt_idx" ON public.flow_runs_y2027m02 USING btree ("organizationId", "enqueuedAt" DESC);
CREATE INDEX "flow_runs_y2027m02_organizationId_enqueuedAt_idx1" ON public.flow_runs_y2027m02 USING btree ("organizationId", "enqueuedAt") WHERE ("computeAttempts" @> '[{"lost": true}]'::jsonb);
CREATE INDEX "flow_runs_y2027m02_organizationId_flowId_enqueuedAt_idx" ON public.flow_runs_y2027m02 USING btree ("organizationId", "flowId", "enqueuedAt" DESC);
CREATE INDEX "flow_runs_y2027m02_organizationId_flowId_status_enqueuedAt_idx" ON public.flow_runs_y2027m02 USING btree ("organizationId", "flowId", status, "enqueuedAt" DESC);
CREATE INDEX "flow_runs_y2027m02_organizationId_flowId_status_finishedAt_idx" ON public.flow_runs_y2027m02 USING btree ("organizationId", "flowId", status, "finishedAt" DESC);
CREATE INDEX "flow_runs_y2027m02_organizationId_idx" ON public.flow_runs_y2027m02 USING btree ("organizationId") WHERE ((status = 'RUNNING'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL));
CREATE INDEX "flow_runs_y2027m02_organizationId_rootFlowRunId_idx" ON public.flow_runs_y2027m02 USING btree ("organizationId", "rootFlowRunId");
CREATE INDEX "flow_runs_y2027m02_organizationId_status_idx" ON public.flow_runs_y2027m02 USING btree ("organizationId", status);
CREATE INDEX "flow_runs_y2027m02_parentFlowRunId_idx" ON public.flow_runs_y2027m02 USING btree ("parentFlowRunId");
CREATE INDEX "flow_runs_y2027m02_priorityTier_organizationId_coalesce_idx" ON public.flow_runs_y2027m02 USING btree ("priorityTier", "organizationId", COALESCE("retryAvailableAt", "enqueuedAt")) WHERE ((status = 'QUEUED'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL) AND ("stepSetId" IS NOT NULL));
CREATE INDEX "flow_runs_y2027m02_priorityTier_organizationId_expr_flowId__idx" ON public.flow_runs_y2027m02 USING btree ("priorityTier", "organizationId", ((attempt > 1)), "flowId", "stepSetId", COALESCE("retryAvailableAt", "enqueuedAt")) WHERE ((status = 'QUEUED'::public.run_status_enum) AND ("executionTargetAgentId" IS NULL) AND ("stepSetId" IS NOT NULL));
CREATE INDEX "flow_runs_y2027m02_sessionId_idx" ON public.flow_runs_y2027m02 USING btree ("sessionId");
CREATE INDEX "flow_runs_y2027m02_status_enqueuedAt_idx" ON public.flow_runs_y2027m02 USING btree (status, "enqueuedAt");
CREATE INDEX "flow_runs_y2027m02_status_heartbeatAt_idx" ON public.flow_runs_y2027m02 USING btree (status, "heartbeatAt");
CREATE INDEX idx_alerts_org_unresolved ON public.alerts USING btree ("organizationId", "createdAt") WHERE ("resolvedAt" IS NULL);
CREATE INDEX idx_billing_event_delivery_claimed_at ON public.billing_event_deliveries USING btree ("claimedAt");
CREATE INDEX idx_dropped_llm_usage_org_occurred ON public.dropped_llm_usage_records USING btree ("organizationId", "occurredAt");
CREATE INDEX idx_flow_ephemeral_created ON public.flows USING btree ("createdDate") WHERE "isEphemeralTestRun";
CREATE INDEX idx_flows_name_trgm ON public.flows USING gin (name public.gin_trgm_ops);
CREATE INDEX idx_flows_org_created_active ON public.flows USING btree ("organizationId", "createdDate") WHERE ("deletedDate" IS NULL);
CREATE INDEX idx_health_transition_at ON public.platform_health_transitions USING btree ("atTs" DESC);
CREATE INDEX idx_health_transition_entity_at ON public.platform_health_transitions USING btree ("entityId", "atTs" DESC);
CREATE INDEX idx_imp_elev_session_requested ON public.impersonation_elevations USING btree ("sessionId", "requestedAt" DESC);
CREATE UNIQUE INDEX idx_imp_session_admin_active ON public.impersonation_sessions USING btree ("adminUserId") WHERE ("endedAt" IS NULL);
CREATE INDEX idx_imp_session_admin_started ON public.impersonation_sessions USING btree ("adminUserId", "startedAt" DESC);
CREATE INDEX idx_imp_session_target_org_started ON public.impersonation_sessions USING btree ("targetOrgId", "startedAt" DESC);
CREATE INDEX idx_imp_session_target_started ON public.impersonation_sessions USING btree ("targetUserId", "startedAt");
CREATE INDEX idx_msf_server ON public.mcp_server_flows USING btree ("mcpServerId");
CREATE INDEX idx_orgs_external_id_trgm ON public.organizations USING gin ("externalOrgId" public.gin_trgm_ops);
CREATE INDEX idx_orgs_name_trgm ON public.organizations USING gin (name public.gin_trgm_ops);
CREATE INDEX idx_pel_actor_occurred_at ON public.platform_event_logs USING btree ("actorUserId", "occurredAt" DESC);
CREATE INDEX idx_pel_event_name_occurred_at ON public.platform_event_logs USING btree ("eventName", "occurredAt" DESC);
CREATE INDEX idx_pel_impersonation_session ON public.platform_event_logs USING btree ("impersonationSessionId") WHERE ("impersonationSessionId" IS NOT NULL);
CREATE INDEX idx_pel_occurred_at ON public.platform_event_logs USING btree ("occurredAt" DESC);
CREATE INDEX idx_pel_org_occurred_at ON public.platform_event_logs USING btree ("organizationId", "occurredAt" DESC);
CREATE INDEX idx_platform_audit_actor ON public.platform_audit_logs USING btree ("actorUserId", "createdAt" DESC);
CREATE INDEX idx_platform_audit_created_at ON public.platform_audit_logs USING btree ("createdAt" DESC);
CREATE INDEX idx_platform_audit_impersonation_session ON public.platform_audit_logs USING btree ("impersonationSessionId") WHERE ("impersonationSessionId" IS NOT NULL);
CREATE INDEX idx_platform_audit_target_org ON public.platform_audit_logs USING btree ("targetOrgId", "createdAt" DESC);
CREATE INDEX idx_refresh_token_sessions_expires_at ON public.refresh_token_sessions USING btree ("expiresAt");
CREATE INDEX idx_refresh_token_sessions_user_id ON public.refresh_token_sessions USING btree ("userId");
CREATE INDEX idx_refused_flow_compute_organization ON public.refused_flow_compute USING btree ("organizationId");
CREATE INDEX idx_tier_routings_tier_status ON public.tier_routings USING btree ("tierKey", status);
CREATE INDEX idx_unsent_usage_next_attempt ON public.unsent_usage USING btree ("nextAttemptAt");
CREATE INDEX idx_users_email_trgm ON public.users USING gin ("emailOrUserName" public.gin_trgm_ops);
CREATE INDEX idx_users_full_name_trgm ON public.users USING gin (name public.gin_trgm_ops);
CREATE INDEX ix_agents_token_lookup ON public.agents USING btree ("tokenLookupKey") WHERE (status = 'ACTIVE'::public.agent_status_enum);
CREATE INDEX ix_consent_acks_lookup ON public.consent_acknowledgements USING btree ("noticeId", "organizationId", "userId", "createdAt");
CREATE INDEX ix_consent_notices_status ON public.consent_notices USING btree (status);
CREATE INDEX ix_conversation_messages_convo_seq ON public.conversation_messages USING btree ("conversationId", seq);
CREATE INDEX ix_conversations_flow ON public.conversations USING btree ("flowId");
CREATE INDEX ix_conversations_org_session ON public.conversations USING btree ("organizationId", "sessionId");
CREATE INDEX ix_flow_runs_org_enqueued_flow_runs_default ON public.flow_runs_default USING btree ("organizationId", "enqueuedAt" DESC);
CREATE INDEX ix_flow_runs_org_flow_enqueued_flow_runs_default ON public.flow_runs_default USING btree ("organizationId", "flowId", "enqueuedAt" DESC);
CREATE INDEX ix_flow_runs_org_flow_status_enqueued_flow_runs_default ON public.flow_runs_default USING btree ("organizationId", "flowId", status, "enqueuedAt" DESC);
CREATE INDEX ix_flow_runs_org_flow_status_finished_flow_runs_default ON public.flow_runs_default USING btree ("organizationId", "flowId", status, "finishedAt" DESC);
CREATE INDEX ix_flow_todo_items_flow ON public.flow_todo_items USING btree ("flowId");
CREATE INDEX ix_flow_todo_items_org ON public.flow_todo_items USING btree ("organizationId");
CREATE INDEX ix_flow_versions_data_gin ON public.flow_versions USING gin (data);
CREATE INDEX ix_notifications_org_created ON public.notifications USING btree ("organizationId", "createdAt");
CREATE INDEX ix_notifications_user_read ON public.notifications USING btree ("userId", "readAt");
CREATE INDEX ix_oauth_authorization_codes_expires_at ON public.oauth_authorization_codes USING btree ("expiresAt");
CREATE INDEX ix_oauth_clients_mcp_server ON public.oauth_clients USING btree ("mcpServerId");
CREATE INDEX ix_oauth_pending_authorizations_expires_at ON public.oauth_pending_authorizations USING btree ("expiresAt");
CREATE INDEX ix_oauth_refresh_tokens_expires_at ON public.oauth_refresh_tokens USING btree ("expiresAt");
CREATE INDEX ix_pro_service_quotes_flow_id ON public.pro_service_quotes USING btree ("flowId");
CREATE INDEX ix_pro_service_quotes_org_status_created ON public.pro_service_quotes USING btree ("organizationId", status, "createdAt");
CREATE INDEX ix_pro_service_quotes_status_created ON public.pro_service_quotes USING btree (status, "createdAt");
CREATE INDEX ix_run_artifact_dedupe ON ONLY public.run_artifacts USING btree ("flowRunId", "vertexId", checksum, filename) WHERE (("vertexId")::text <> 'run'::text);
CREATE INDEX "ix_slack_processed_events_processedAt" ON public.slack_processed_events USING btree ("processedAt");
CREATE INDEX ix_template_reports_template_status ON public.template_reports USING btree ("templateId", status);
CREATE INDEX ix_templates_review_status ON public.templates USING btree ("reviewStatus");
CREATE UNIQUE INDEX ix_users_apple_user_id ON public.users USING btree ("appleUserId") WHERE ("appleUserId" IS NOT NULL);
CREATE UNIQUE INDEX ix_users_facebook_user_id ON public.users USING btree ("facebookUserId") WHERE ("facebookUserId" IS NOT NULL);
CREATE UNIQUE INDEX ix_users_google_user_id ON public.users USING btree ("googleUserId") WHERE ("googleUserId" IS NOT NULL);
CREATE INDEX run_artifact_expires_idx ON ONLY public.run_artifacts USING btree ("expiresAt") WHERE ("expiresAt" IS NOT NULL);
CREATE INDEX "run_artifact_default_expiresAt_idx" ON public.run_artifacts_default USING btree ("expiresAt") WHERE ("expiresAt" IS NOT NULL);
CREATE INDEX "run_artifact_default_flowRunId_idx" ON public.run_artifacts_default USING btree ("flowRunId");
CREATE INDEX run_artifact_org_created_idx ON ONLY public.run_artifacts USING btree ("organizationId", "createdAt");
CREATE INDEX "run_artifact_default_organizationId_createdAt_idx" ON public.run_artifacts_default USING btree ("organizationId", "createdAt");
CREATE INDEX run_artifact_org_run_idx ON ONLY public.run_artifacts USING btree ("organizationId", "flowRunId");
CREATE INDEX "run_artifact_default_organizationId_flowRunId_idx" ON public.run_artifacts_default USING btree ("organizationId", "flowRunId");
CREATE INDEX "run_artifacts_default_flowRunId_vertexId_checksum_filename_idx" ON public.run_artifacts_default USING btree ("flowRunId", "vertexId", checksum, filename) WHERE (("vertexId")::text <> 'run'::text);
CREATE INDEX "run_artifacts_y2026m12_expiresAt_idx" ON public.run_artifacts_y2026m12 USING btree ("expiresAt") WHERE ("expiresAt" IS NOT NULL);
CREATE INDEX "run_artifacts_y2026m12_flowRunId_idx" ON public.run_artifacts_y2026m12 USING btree ("flowRunId");
CREATE INDEX "run_artifacts_y2026m12_flowRunId_vertexId_checksum_filename_idx" ON public.run_artifacts_y2026m12 USING btree ("flowRunId", "vertexId", checksum, filename) WHERE (("vertexId")::text <> 'run'::text);
CREATE INDEX "run_artifacts_y2026m12_organizationId_createdAt_idx" ON public.run_artifacts_y2026m12 USING btree ("organizationId", "createdAt");
CREATE INDEX "run_artifacts_y2026m12_organizationId_flowRunId_idx" ON public.run_artifacts_y2026m12 USING btree ("organizationId", "flowRunId");
CREATE INDEX "run_artifacts_y2027m01_expiresAt_idx" ON public.run_artifacts_y2027m01 USING btree ("expiresAt") WHERE ("expiresAt" IS NOT NULL);
CREATE INDEX "run_artifacts_y2027m01_flowRunId_idx" ON public.run_artifacts_y2027m01 USING btree ("flowRunId");
CREATE INDEX "run_artifacts_y2027m01_flowRunId_vertexId_checksum_filename_idx" ON public.run_artifacts_y2027m01 USING btree ("flowRunId", "vertexId", checksum, filename) WHERE (("vertexId")::text <> 'run'::text);
CREATE INDEX "run_artifacts_y2027m01_organizationId_createdAt_idx" ON public.run_artifacts_y2027m01 USING btree ("organizationId", "createdAt");
CREATE INDEX "run_artifacts_y2027m01_organizationId_flowRunId_idx" ON public.run_artifacts_y2027m01 USING btree ("organizationId", "flowRunId");
CREATE INDEX "run_artifacts_y2027m02_expiresAt_idx" ON public.run_artifacts_y2027m02 USING btree ("expiresAt") WHERE ("expiresAt" IS NOT NULL);
CREATE INDEX "run_artifacts_y2027m02_flowRunId_idx" ON public.run_artifacts_y2027m02 USING btree ("flowRunId");
CREATE INDEX "run_artifacts_y2027m02_flowRunId_vertexId_checksum_filename_idx" ON public.run_artifacts_y2027m02 USING btree ("flowRunId", "vertexId", checksum, filename) WHERE (("vertexId")::text <> 'run'::text);
CREATE INDEX "run_artifacts_y2027m02_organizationId_createdAt_idx" ON public.run_artifacts_y2027m02 USING btree ("organizationId", "createdAt");
CREATE INDEX "run_artifacts_y2027m02_organizationId_flowRunId_idx" ON public.run_artifacts_y2027m02 USING btree ("organizationId", "flowRunId");
CREATE UNIQUE INDEX uq_assist_platform_configs_singleton ON public.assist_platform_configs USING btree ((true));
CREATE UNIQUE INDEX uq_category_name_lower ON public.categories USING btree (lower((name)::text));
CREATE UNIQUE INDEX uq_consent_acks_once_org ON public.consent_acknowledgements USING btree ("noticeId", "noticeVersion", "organizationId") WHERE ((frequency = 'ONCE'::public.consent_frequency_enum) AND ("userId" IS NULL));
CREATE UNIQUE INDEX uq_consent_acks_once_per_user ON public.consent_acknowledgements USING btree ("noticeId", "noticeVersion", "organizationId", "userId") WHERE ((frequency = 'ONCE'::public.consent_frequency_enum) AND ("userId" IS NOT NULL));
CREATE UNIQUE INDEX uq_consent_notices_key ON public.consent_notices USING btree (key);
CREATE UNIQUE INDEX uq_dropped_llm_usage_reject_idem ON public.dropped_llm_usage_records USING btree ("idempotencyKey") WHERE (source = 'TOKEN_SVC_REJECT'::text);
CREATE UNIQUE INDEX uq_mcp_servers_org_slug ON public.mcp_servers USING btree ("organizationId", slug);
CREATE UNIQUE INDEX uq_msf_server_flow ON public.mcp_server_flows USING btree ("mcpServerId", "flowId");
CREATE UNIQUE INDEX uq_msf_server_toolname ON public.mcp_server_flows USING btree ("mcpServerId", "toolName") WHERE ("toolName" IS NOT NULL);
CREATE UNIQUE INDEX uq_mstn_server_flow ON public.mcp_server_tool_names USING btree ("mcpServerId", "flowId");
CREATE UNIQUE INDEX uq_mstn_server_toolname ON public.mcp_server_tool_names USING btree ("mcpServerId", "toolName");
CREATE UNIQUE INDEX uq_oauth_authorization_codes_code_sha256 ON public.oauth_authorization_codes USING btree ("codeSha256");
CREATE UNIQUE INDEX uq_oauth_consent_grants_user_client_server ON public.oauth_consent_grants USING btree ("userId", "clientId", "mcpServerId");
CREATE UNIQUE INDEX uq_oauth_pending_authorizations_ticket_sha256 ON public.oauth_pending_authorizations USING btree ("ticketSha256");
CREATE UNIQUE INDEX uq_oauth_refresh_tokens_token_sha256 ON public.oauth_refresh_tokens USING btree ("tokenSha256");
CREATE UNIQUE INDEX uq_template_installs_org ON public.template_installs USING btree ("templateId", "organizationId");
CREATE UNIQUE INDEX uq_template_name_per_scope ON public.templates USING btree (COALESCE("organizationId", '00000000-0000-0000-0000-000000000000'::uuid), lower((name)::text));
CREATE UNIQUE INDEX uq_template_ratings_user ON public.template_ratings USING btree ("templateId", "userId");
CREATE UNIQUE INDEX uq_template_reports_open_per_user ON public.template_reports USING btree ("templateId", "reportedByUserId") WHERE (status = 'OPEN'::public.template_report_status_enum);
CREATE UNIQUE INDEX ux_triggers_flow_vertex_live ON public.triggers USING btree ("flowId", "vertexId") WHERE ("deletedDate" IS NULL);
ALTER INDEX public.idx_flow_run_vertex_result_run_vertex_iter ATTACH PARTITION public."flow_run_vertex_results_defau_flowRunId_vertexId_iterationI_idx";
ALTER INDEX public.idx_flow_run_vertex_result_run_vertex_path ATTACH PARTITION public."flow_run_vertex_results_defau_flowRunId_vertexId_loopIterat_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_componentId_status_createdAt" ATTACH PARTITION public."flow_run_vertex_results_defaul_componentId_status_createdAt_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_flowRunId_eventSeq" ATTACH PARTITION public."flow_run_vertex_results_default_flowRunId_eventSeq_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_organizationId_createdAt" ATTACH PARTITION public."flow_run_vertex_results_default_organizationId_createdAt_idx";
ALTER INDEX public."PK_flow_run_vertex_results" ATTACH PARTITION public.flow_run_vertex_results_default_pkey;
ALTER INDEX public.idx_frvr_usage_event_id_null ATTACH PARTITION public.flow_run_vertex_results_default_usage_retry;
ALTER INDEX public."IDX_flow_run_vertex_results_vendor_calls" ATTACH PARTITION public.flow_run_vertex_results_default_vcalls;
ALTER INDEX public."IDX_flow_run_vertex_results_vendor_failures" ATTACH PARTITION public.flow_run_vertex_results_default_vfailures;
ALTER INDEX public.idx_frvr_usage_event_id_null ATTACH PARTITION public."flow_run_vertex_results_y2026_createdAt_flowRunVertexResult_idx";
ALTER INDEX public.idx_flow_run_vertex_result_run_vertex_iter ATTACH PARTITION public."flow_run_vertex_results_y2026_flowRunId_vertexId_iterationI_idx";
ALTER INDEX public.idx_flow_run_vertex_result_run_vertex_path ATTACH PARTITION public."flow_run_vertex_results_y2026_flowRunId_vertexId_loopIterat_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_vendor_calls" ATTACH PARTITION public."flow_run_vertex_results_y2026m12_createdAt_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_vendor_failures" ATTACH PARTITION public."flow_run_vertex_results_y2026m12_createdAt_idx1";
ALTER INDEX public."IDX_flow_run_vertex_results_flowRunId_eventSeq" ATTACH PARTITION public."flow_run_vertex_results_y2026m12_flowRunId_eventSeq_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_organizationId_createdAt" ATTACH PARTITION public."flow_run_vertex_results_y2026m12_organizationId_createdAt_idx";
ALTER INDEX public."PK_flow_run_vertex_results" ATTACH PARTITION public.flow_run_vertex_results_y2026m12_pkey;
ALTER INDEX public."IDX_flow_run_vertex_results_componentId_status_createdAt" ATTACH PARTITION public."flow_run_vertex_results_y2026m_componentId_status_createdAt_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_componentId_status_createdAt" ATTACH PARTITION public."flow_run_vertex_results_y2027_componentId_status_createdAt_idx1";
ALTER INDEX public.idx_frvr_usage_event_id_null ATTACH PARTITION public."flow_run_vertex_results_y2027_createdAt_flowRunVertexResul_idx1";
ALTER INDEX public.idx_frvr_usage_event_id_null ATTACH PARTITION public."flow_run_vertex_results_y2027_createdAt_flowRunVertexResult_idx";
ALTER INDEX public.idx_flow_run_vertex_result_run_vertex_iter ATTACH PARTITION public."flow_run_vertex_results_y2027_flowRunId_vertexId_iterationI_idx";
ALTER INDEX public.idx_flow_run_vertex_result_run_vertex_iter ATTACH PARTITION public."flow_run_vertex_results_y2027_flowRunId_vertexId_iteration_idx1";
ALTER INDEX public.idx_flow_run_vertex_result_run_vertex_path ATTACH PARTITION public."flow_run_vertex_results_y2027_flowRunId_vertexId_loopItera_idx1";
ALTER INDEX public.idx_flow_run_vertex_result_run_vertex_path ATTACH PARTITION public."flow_run_vertex_results_y2027_flowRunId_vertexId_loopIterat_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_vendor_calls" ATTACH PARTITION public."flow_run_vertex_results_y2027m01_createdAt_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_vendor_failures" ATTACH PARTITION public."flow_run_vertex_results_y2027m01_createdAt_idx1";
ALTER INDEX public."IDX_flow_run_vertex_results_flowRunId_eventSeq" ATTACH PARTITION public."flow_run_vertex_results_y2027m01_flowRunId_eventSeq_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_organizationId_createdAt" ATTACH PARTITION public."flow_run_vertex_results_y2027m01_organizationId_createdAt_idx";
ALTER INDEX public."PK_flow_run_vertex_results" ATTACH PARTITION public.flow_run_vertex_results_y2027m01_pkey;
ALTER INDEX public."IDX_flow_run_vertex_results_vendor_calls" ATTACH PARTITION public."flow_run_vertex_results_y2027m02_createdAt_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_vendor_failures" ATTACH PARTITION public."flow_run_vertex_results_y2027m02_createdAt_idx1";
ALTER INDEX public."IDX_flow_run_vertex_results_flowRunId_eventSeq" ATTACH PARTITION public."flow_run_vertex_results_y2027m02_flowRunId_eventSeq_idx";
ALTER INDEX public."IDX_flow_run_vertex_results_organizationId_createdAt" ATTACH PARTITION public."flow_run_vertex_results_y2027m02_organizationId_createdAt_idx";
ALTER INDEX public."PK_flow_run_vertex_results" ATTACH PARTITION public.flow_run_vertex_results_y2027m02_pkey;
ALTER INDEX public."IDX_flow_run_vertex_results_componentId_status_createdAt" ATTACH PARTITION public."flow_run_vertex_results_y2027m_componentId_status_createdAt_idx";
ALTER INDEX public.flow_runs_failed_recent_idx ATTACH PARTITION public.flow_runs_default_coalesce_idx;
ALTER INDEX public.idx_flow_runs_compute_uncharged_waiting ATTACH PARTITION public.flow_runs_default_cwaiting;
ALTER INDEX public."IDX_flow_runs_executionTargetAgentId" ATTACH PARTITION public."flow_runs_default_executionTargetAgentId_idx";
ALTER INDEX public.idx_flow_runs_compute_uncharged ATTACH PARTITION public."flow_runs_default_finishedAt_idx";
ALTER INDEX public."IDX_flow_runs_flowVersionId" ATTACH PARTITION public."flow_runs_default_flowVersionId_idx";
ALTER INDEX public.idx_flow_runs_lost ATTACH PARTITION public.flow_runs_default_lost;
ALTER INDEX public.idx_flow_runs_mcp_server ATTACH PARTITION public."flow_runs_default_mcpServerId_idx";
ALTER INDEX public."IDX_flow_runs_org_root" ATTACH PARTITION public."flow_runs_default_organizationId_rootFlowRunId_idx";
ALTER INDEX public."IDX_flow_runs_org_status" ATTACH PARTITION public."flow_runs_default_organizationId_status_idx";
ALTER INDEX public.idx_flow_runs_org_lost ATTACH PARTITION public.flow_runs_default_orglost;
ALTER INDEX public.idx_flow_runs_org_running ATTACH PARTITION public.flow_runs_default_orgrun;
ALTER INDEX public."IDX_flow_runs_parentFlowRunId" ATTACH PARTITION public."flow_runs_default_parentFlowRunId_idx";
ALTER INDEX public."PK_flow_runs" ATTACH PARTITION public.flow_runs_default_pkey;
ALTER INDEX public.idx_flow_runs_queue ATTACH PARTITION public.flow_runs_default_queue;
ALTER INDEX public.idx_flow_runs_queue_flows ATTACH PARTITION public.flow_runs_default_queuef;
ALTER INDEX public."ix_flow_runs_sessionId" ATTACH PARTITION public."flow_runs_default_sessionId_idx";
ALTER INDEX public."IDX_flow_runs_status_enqueued" ATTACH PARTITION public."flow_runs_default_status_enqueuedAt_idx";
ALTER INDEX public."IDX_flow_runs_status_heartbeat" ATTACH PARTITION public."flow_runs_default_status_heartbeatAt_idx";
ALTER INDEX public.flow_runs_failed_recent_idx ATTACH PARTITION public.flow_runs_y2026m12_coalesce_idx;
ALTER INDEX public."IDX_flow_runs_executionTargetAgentId" ATTACH PARTITION public."flow_runs_y2026m12_executionTargetAgentId_idx";
ALTER INDEX public.idx_flow_runs_compute_uncharged ATTACH PARTITION public."flow_runs_y2026m12_finishedAt_idx";
ALTER INDEX public.idx_flow_runs_compute_uncharged_waiting ATTACH PARTITION public."flow_runs_y2026m12_finishedAt_idx1";
ALTER INDEX public.idx_flow_runs_lost ATTACH PARTITION public."flow_runs_y2026m12_flowId_enqueuedAt_idx";
ALTER INDEX public."IDX_flow_runs_flowVersionId" ATTACH PARTITION public."flow_runs_y2026m12_flowVersionId_idx";
ALTER INDEX public.idx_flow_runs_mcp_server ATTACH PARTITION public."flow_runs_y2026m12_mcpServerId_idx";
ALTER INDEX public.ix_flow_runs_org_enqueued ATTACH PARTITION public."flow_runs_y2026m12_organizationId_enqueuedAt_idx";
ALTER INDEX public.idx_flow_runs_org_lost ATTACH PARTITION public."flow_runs_y2026m12_organizationId_enqueuedAt_idx1";
ALTER INDEX public.ix_flow_runs_org_flow_enqueued ATTACH PARTITION public."flow_runs_y2026m12_organizationId_flowId_enqueuedAt_idx";
ALTER INDEX public.ix_flow_runs_org_flow_status_enqueued ATTACH PARTITION public."flow_runs_y2026m12_organizationId_flowId_status_enqueuedAt_idx";
ALTER INDEX public.ix_flow_runs_org_flow_status_finished ATTACH PARTITION public."flow_runs_y2026m12_organizationId_flowId_status_finishedAt_idx";
ALTER INDEX public.idx_flow_runs_org_running ATTACH PARTITION public."flow_runs_y2026m12_organizationId_idx";
ALTER INDEX public."IDX_flow_runs_org_root" ATTACH PARTITION public."flow_runs_y2026m12_organizationId_rootFlowRunId_idx";
ALTER INDEX public."IDX_flow_runs_org_status" ATTACH PARTITION public."flow_runs_y2026m12_organizationId_status_idx";
ALTER INDEX public."IDX_flow_runs_parentFlowRunId" ATTACH PARTITION public."flow_runs_y2026m12_parentFlowRunId_idx";
ALTER INDEX public."PK_flow_runs" ATTACH PARTITION public.flow_runs_y2026m12_pkey;
ALTER INDEX public.idx_flow_runs_queue ATTACH PARTITION public."flow_runs_y2026m12_priorityTier_organizationId_coalesce_idx";
ALTER INDEX public.idx_flow_runs_queue_flows ATTACH PARTITION public."flow_runs_y2026m12_priorityTier_organizationId_expr_flowId__idx";
ALTER INDEX public."ix_flow_runs_sessionId" ATTACH PARTITION public."flow_runs_y2026m12_sessionId_idx";
ALTER INDEX public."IDX_flow_runs_status_enqueued" ATTACH PARTITION public."flow_runs_y2026m12_status_enqueuedAt_idx";
ALTER INDEX public."IDX_flow_runs_status_heartbeat" ATTACH PARTITION public."flow_runs_y2026m12_status_heartbeatAt_idx";
ALTER INDEX public.flow_runs_failed_recent_idx ATTACH PARTITION public.flow_runs_y2027m01_coalesce_idx;
ALTER INDEX public."IDX_flow_runs_executionTargetAgentId" ATTACH PARTITION public."flow_runs_y2027m01_executionTargetAgentId_idx";
ALTER INDEX public.idx_flow_runs_compute_uncharged ATTACH PARTITION public."flow_runs_y2027m01_finishedAt_idx";
ALTER INDEX public.idx_flow_runs_compute_uncharged_waiting ATTACH PARTITION public."flow_runs_y2027m01_finishedAt_idx1";
ALTER INDEX public.idx_flow_runs_lost ATTACH PARTITION public."flow_runs_y2027m01_flowId_enqueuedAt_idx";
ALTER INDEX public."IDX_flow_runs_flowVersionId" ATTACH PARTITION public."flow_runs_y2027m01_flowVersionId_idx";
ALTER INDEX public.idx_flow_runs_mcp_server ATTACH PARTITION public."flow_runs_y2027m01_mcpServerId_idx";
ALTER INDEX public.ix_flow_runs_org_enqueued ATTACH PARTITION public."flow_runs_y2027m01_organizationId_enqueuedAt_idx";
ALTER INDEX public.idx_flow_runs_org_lost ATTACH PARTITION public."flow_runs_y2027m01_organizationId_enqueuedAt_idx1";
ALTER INDEX public.ix_flow_runs_org_flow_enqueued ATTACH PARTITION public."flow_runs_y2027m01_organizationId_flowId_enqueuedAt_idx";
ALTER INDEX public.ix_flow_runs_org_flow_status_enqueued ATTACH PARTITION public."flow_runs_y2027m01_organizationId_flowId_status_enqueuedAt_idx";
ALTER INDEX public.ix_flow_runs_org_flow_status_finished ATTACH PARTITION public."flow_runs_y2027m01_organizationId_flowId_status_finishedAt_idx";
ALTER INDEX public.idx_flow_runs_org_running ATTACH PARTITION public."flow_runs_y2027m01_organizationId_idx";
ALTER INDEX public."IDX_flow_runs_org_root" ATTACH PARTITION public."flow_runs_y2027m01_organizationId_rootFlowRunId_idx";
ALTER INDEX public."IDX_flow_runs_org_status" ATTACH PARTITION public."flow_runs_y2027m01_organizationId_status_idx";
ALTER INDEX public."IDX_flow_runs_parentFlowRunId" ATTACH PARTITION public."flow_runs_y2027m01_parentFlowRunId_idx";
ALTER INDEX public."PK_flow_runs" ATTACH PARTITION public.flow_runs_y2027m01_pkey;
ALTER INDEX public.idx_flow_runs_queue ATTACH PARTITION public."flow_runs_y2027m01_priorityTier_organizationId_coalesce_idx";
ALTER INDEX public.idx_flow_runs_queue_flows ATTACH PARTITION public."flow_runs_y2027m01_priorityTier_organizationId_expr_flowId__idx";
ALTER INDEX public."ix_flow_runs_sessionId" ATTACH PARTITION public."flow_runs_y2027m01_sessionId_idx";
ALTER INDEX public."IDX_flow_runs_status_enqueued" ATTACH PARTITION public."flow_runs_y2027m01_status_enqueuedAt_idx";
ALTER INDEX public."IDX_flow_runs_status_heartbeat" ATTACH PARTITION public."flow_runs_y2027m01_status_heartbeatAt_idx";
ALTER INDEX public.flow_runs_failed_recent_idx ATTACH PARTITION public.flow_runs_y2027m02_coalesce_idx;
ALTER INDEX public."IDX_flow_runs_executionTargetAgentId" ATTACH PARTITION public."flow_runs_y2027m02_executionTargetAgentId_idx";
ALTER INDEX public.idx_flow_runs_compute_uncharged ATTACH PARTITION public."flow_runs_y2027m02_finishedAt_idx";
ALTER INDEX public.idx_flow_runs_compute_uncharged_waiting ATTACH PARTITION public."flow_runs_y2027m02_finishedAt_idx1";
ALTER INDEX public.idx_flow_runs_lost ATTACH PARTITION public."flow_runs_y2027m02_flowId_enqueuedAt_idx";
ALTER INDEX public."IDX_flow_runs_flowVersionId" ATTACH PARTITION public."flow_runs_y2027m02_flowVersionId_idx";
ALTER INDEX public.idx_flow_runs_mcp_server ATTACH PARTITION public."flow_runs_y2027m02_mcpServerId_idx";
ALTER INDEX public.ix_flow_runs_org_enqueued ATTACH PARTITION public."flow_runs_y2027m02_organizationId_enqueuedAt_idx";
ALTER INDEX public.idx_flow_runs_org_lost ATTACH PARTITION public."flow_runs_y2027m02_organizationId_enqueuedAt_idx1";
ALTER INDEX public.ix_flow_runs_org_flow_enqueued ATTACH PARTITION public."flow_runs_y2027m02_organizationId_flowId_enqueuedAt_idx";
ALTER INDEX public.ix_flow_runs_org_flow_status_enqueued ATTACH PARTITION public."flow_runs_y2027m02_organizationId_flowId_status_enqueuedAt_idx";
ALTER INDEX public.ix_flow_runs_org_flow_status_finished ATTACH PARTITION public."flow_runs_y2027m02_organizationId_flowId_status_finishedAt_idx";
ALTER INDEX public.idx_flow_runs_org_running ATTACH PARTITION public."flow_runs_y2027m02_organizationId_idx";
ALTER INDEX public."IDX_flow_runs_org_root" ATTACH PARTITION public."flow_runs_y2027m02_organizationId_rootFlowRunId_idx";
ALTER INDEX public."IDX_flow_runs_org_status" ATTACH PARTITION public."flow_runs_y2027m02_organizationId_status_idx";
ALTER INDEX public."IDX_flow_runs_parentFlowRunId" ATTACH PARTITION public."flow_runs_y2027m02_parentFlowRunId_idx";
ALTER INDEX public."PK_flow_runs" ATTACH PARTITION public.flow_runs_y2027m02_pkey;
ALTER INDEX public.idx_flow_runs_queue ATTACH PARTITION public."flow_runs_y2027m02_priorityTier_organizationId_coalesce_idx";
ALTER INDEX public.idx_flow_runs_queue_flows ATTACH PARTITION public."flow_runs_y2027m02_priorityTier_organizationId_expr_flowId__idx";
ALTER INDEX public."ix_flow_runs_sessionId" ATTACH PARTITION public."flow_runs_y2027m02_sessionId_idx";
ALTER INDEX public."IDX_flow_runs_status_enqueued" ATTACH PARTITION public."flow_runs_y2027m02_status_enqueuedAt_idx";
ALTER INDEX public."IDX_flow_runs_status_heartbeat" ATTACH PARTITION public."flow_runs_y2027m02_status_heartbeatAt_idx";
ALTER INDEX public.ix_flow_runs_org_enqueued ATTACH PARTITION public.ix_flow_runs_org_enqueued_flow_runs_default;
ALTER INDEX public.ix_flow_runs_org_flow_enqueued ATTACH PARTITION public.ix_flow_runs_org_flow_enqueued_flow_runs_default;
ALTER INDEX public.ix_flow_runs_org_flow_status_enqueued ATTACH PARTITION public.ix_flow_runs_org_flow_status_enqueued_flow_runs_default;
ALTER INDEX public.ix_flow_runs_org_flow_status_finished ATTACH PARTITION public.ix_flow_runs_org_flow_status_finished_flow_runs_default;
ALTER INDEX public.run_artifact_expires_idx ATTACH PARTITION public."run_artifact_default_expiresAt_idx";
ALTER INDEX public."IDX_run_artifact_flowRunId" ATTACH PARTITION public."run_artifact_default_flowRunId_idx";
ALTER INDEX public.run_artifact_org_created_idx ATTACH PARTITION public."run_artifact_default_organizationId_createdAt_idx";
ALTER INDEX public.run_artifact_org_run_idx ATTACH PARTITION public."run_artifact_default_organizationId_flowRunId_idx";
ALTER INDEX public."PK_run_artifact" ATTACH PARTITION public.run_artifact_default_pkey;
ALTER INDEX public.ix_run_artifact_dedupe ATTACH PARTITION public."run_artifacts_default_flowRunId_vertexId_checksum_filename_idx";
ALTER INDEX public.run_artifact_expires_idx ATTACH PARTITION public."run_artifacts_y2026m12_expiresAt_idx";
ALTER INDEX public."IDX_run_artifact_flowRunId" ATTACH PARTITION public."run_artifacts_y2026m12_flowRunId_idx";
ALTER INDEX public.ix_run_artifact_dedupe ATTACH PARTITION public."run_artifacts_y2026m12_flowRunId_vertexId_checksum_filename_idx";
ALTER INDEX public.run_artifact_org_created_idx ATTACH PARTITION public."run_artifacts_y2026m12_organizationId_createdAt_idx";
ALTER INDEX public.run_artifact_org_run_idx ATTACH PARTITION public."run_artifacts_y2026m12_organizationId_flowRunId_idx";
ALTER INDEX public."PK_run_artifact" ATTACH PARTITION public.run_artifacts_y2026m12_pkey;
ALTER INDEX public.run_artifact_expires_idx ATTACH PARTITION public."run_artifacts_y2027m01_expiresAt_idx";
ALTER INDEX public."IDX_run_artifact_flowRunId" ATTACH PARTITION public."run_artifacts_y2027m01_flowRunId_idx";
ALTER INDEX public.ix_run_artifact_dedupe ATTACH PARTITION public."run_artifacts_y2027m01_flowRunId_vertexId_checksum_filename_idx";
ALTER INDEX public.run_artifact_org_created_idx ATTACH PARTITION public."run_artifacts_y2027m01_organizationId_createdAt_idx";
ALTER INDEX public.run_artifact_org_run_idx ATTACH PARTITION public."run_artifacts_y2027m01_organizationId_flowRunId_idx";
ALTER INDEX public."PK_run_artifact" ATTACH PARTITION public.run_artifacts_y2027m01_pkey;
ALTER INDEX public.run_artifact_expires_idx ATTACH PARTITION public."run_artifacts_y2027m02_expiresAt_idx";
ALTER INDEX public."IDX_run_artifact_flowRunId" ATTACH PARTITION public."run_artifacts_y2027m02_flowRunId_idx";
ALTER INDEX public.ix_run_artifact_dedupe ATTACH PARTITION public."run_artifacts_y2027m02_flowRunId_vertexId_checksum_filename_idx";
ALTER INDEX public.run_artifact_org_created_idx ATTACH PARTITION public."run_artifacts_y2027m02_organizationId_createdAt_idx";
ALTER INDEX public.run_artifact_org_run_idx ATTACH PARTITION public."run_artifacts_y2027m02_organizationId_flowRunId_idx";
ALTER INDEX public."PK_run_artifact" ATTACH PARTITION public.run_artifacts_y2027m02_pkey;
CREATE TRIGGER "TRG_connector_instances_made_for" AFTER INSERT OR UPDATE OF "secretRefId", metadata ON public.connector_instances FOR EACH ROW WHEN (((new."secretRefId" IS NOT NULL) AND ((new.metadata ->> 'oauthAccountId'::text) IS NOT NULL))) EXECUTE FUNCTION public.connector_instances_made_for();
CREATE TRIGGER "TRG_flow_runs_compute_attempts" BEFORE UPDATE OF status ON public.flow_runs FOR EACH ROW WHEN (((old.status IS DISTINCT FROM new.status) AND ((old.status = 'RUNNING'::public.run_status_enum) OR (new.status = 'RUNNING'::public.run_status_enum)))) EXECUTE FUNCTION public.flow_runs_compute_attempts();
CREATE TRIGGER "TRG_flow_runs_compute_loss_allowance" BEFORE UPDATE OF status ON public.flow_runs FOR EACH ROW WHEN (((old.status = 'RUNNING'::public.run_status_enum) AND (new.status <> 'RUNNING'::public.run_status_enum) AND ((new."computeAttempts" -> '-1'::integer) @> '{"lost": true}'::jsonb))) EXECUTE FUNCTION public.flow_runs_compute_loss_allowance();
CREATE TRIGGER "TRG_organization_vaults_key_change" BEFORE UPDATE ON public.organization_vaults FOR EACH ROW WHEN (((new."kekVersion" IS DISTINCT FROM old."kekVersion") OR (new."canaryCiphertext" IS DISTINCT FROM old."canaryCiphertext") OR (new."pendingKekVersion" IS DISTINCT FROM old."pendingKekVersion") OR (new."pendingCanaryCiphertext" IS DISTINCT FROM old."pendingCanaryCiphertext"))) EXECUTE FUNCTION public.check_vault_key_change();
CREATE TRIGGER "TRG_secret_refs_deleted" AFTER DELETE ON public.secret_refs FOR EACH ROW EXECUTE FUNCTION public.list_value_of_deleted_secret();
CREATE TRIGGER "TRG_secret_refs_made_for" BEFORE INSERT ON public.secret_refs FOR EACH ROW WHEN ((new."madeFor" IS NULL)) EXECUTE FUNCTION public.secret_refs_made_for();
CREATE TRIGGER "TRG_secret_refs_value_change" BEFORE INSERT OR UPDATE OF "vaultPath", "wrappedDek", "kekVersion", "migrationState" ON public.secret_refs FOR EACH ROW EXECUTE FUNCTION public.check_secret_value_change();
ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT "FK_04b600555b80cc0e0fe7bc600fb" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.flow_versions
    ADD CONSTRAINT "FK_05e1926efd734e5a19efda7680e" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT "FK_06792d0c62ce6b0203c03643cdd" FOREIGN KEY ("permissionId") REFERENCES public.permissions("permissionId");
ALTER TABLE ONLY public.permissions
    ADD CONSTRAINT "FK_09291699e047494cb6fbf49a32f" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.triggers
    ADD CONSTRAINT "FK_097c4d773aac55420d88514adc6" FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE CASCADE;
ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT "FK_0ad7872b981608d20138a28d5bc" FOREIGN KEY ("relatedAlertId") REFERENCES public.alerts("alertId") ON DELETE SET NULL;
ALTER TABLE ONLY public.triggers
    ADD CONSTRAINT "FK_12616e476e7ec3606958c9428e6" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.flow_secret_bindings
    ADD CONSTRAINT "FK_14fd238fb8fd758e4022a48669a" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.template_categories
    ADD CONSTRAINT "FK_1b476c1771d0790044cf7e6e887" FOREIGN KEY ("templateId") REFERENCES public.templates("templateId") ON UPDATE CASCADE ON DELETE CASCADE;
ALTER TABLE ONLY public.templates
    ADD CONSTRAINT "FK_1b7c8e48218dfe6fce78ea8ebe1" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.connector_instances
    ADD CONSTRAINT "FK_1c2642fd7d64c0f3b7d98abcaba" FOREIGN KEY ("connectorId") REFERENCES public.connectors("connectorId") ON DELETE RESTRICT;
ALTER TABLE ONLY public.secret_access_logs
    ADD CONSTRAINT "FK_1d3f67f96b101114b6ea987a579" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.organization_vaults
    ADD CONSTRAINT "FK_1f6bae8ed5c9ca9a6056a901f29" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.template_categories
    ADD CONSTRAINT "FK_20d6685d839579526051c07feae" FOREIGN KEY ("categoryId") REFERENCES public.categories("categoryId") ON UPDATE CASCADE ON DELETE CASCADE;
ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT "FK_23e8af25130fddb469f413e3c2c" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.flows
    ADD CONSTRAINT "FK_24db7e8888b87166710006c50a2" FOREIGN KEY ("lockedByUserId") REFERENCES public.users("userId") ON DELETE SET NULL;
ALTER TABLE ONLY public.assist_org_configs
    ADD CONSTRAINT "FK_2d539fe24a1f1591ee8e565c620" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.organizations
    ADD CONSTRAINT "FK_2fba6a71f3e78aa6896e0163d29" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.refresh_token_sessions
    ADD CONSTRAINT "FK_3884569cc2942cd3995dcb924a8" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.role_memberships
    ADD CONSTRAINT "FK_40374809de774057e10ee6cd962" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.flows
    ADD CONSTRAINT "FK_462c60f70cd2b3deff46b6bff20" FOREIGN KEY ("draftVersionId") REFERENCES public.flow_versions("flowVersionId") ON DELETE SET NULL;
ALTER TABLE ONLY public.webhook_deliveries
    ADD CONSTRAINT "FK_4d644409e233784b1759ff9cde7" FOREIGN KEY ("triggerId") REFERENCES public.triggers("triggerId") ON DELETE SET NULL;
ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT "FK_5259a93699bf6b47307fbb2f04e" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.connector_instances
    ADD CONSTRAINT "FK_58113c128efd87b820937c17cd7" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.role_memberships
    ADD CONSTRAINT "FK_5ac5ee41df3bc041e8adaacba5f" FOREIGN KEY ("roleId") REFERENCES public.roles("roleId");
ALTER TABLE ONLY public.secret_refs
    ADD CONSTRAINT "FK_5f48f5b3b63e54426096251c8b6" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.triggers
    ADD CONSTRAINT "FK_80741fe185f9aa1e8c457f221f6" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.webhook_deliveries
    ADD CONSTRAINT "FK_846d97c6f54492dd89794a75422" FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE SET NULL;
ALTER TABLE ONLY public.flows
    ADD CONSTRAINT "FK_8506ca6b9fa9a493cd45c397f6a" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT "FK_8c44224612ccada6908363d529e" FOREIGN KEY ("ackBy") REFERENCES public.users("userId") ON DELETE SET NULL;
ALTER TABLE ONLY public.flow_versions
    ADD CONSTRAINT "FK_94fc26fc94a4f8b96f09bb0b79e" FOREIGN KEY ("createdByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.flow_secret_bindings
    ADD CONSTRAINT "FK_9ae5332d3b8aed7692e67abace5" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.flow_secret_bindings
    ADD CONSTRAINT "FK_9d1b45e10ec457910a09fe92220" FOREIGN KEY ("secretRefId") REFERENCES public.secret_refs("secretRefId") ON DELETE RESTRICT;
ALTER TABLE ONLY public.flows
    ADD CONSTRAINT "FK_a00cc4dd354624a335a77071363" FOREIGN KEY ("publishedVersionId") REFERENCES public.flow_versions("flowVersionId") ON DELETE SET NULL;
ALTER TABLE ONLY public.secret_refs
    ADD CONSTRAINT "FK_a1dbe370ab2edff6b503dc5e4c9" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.flows
    ADD CONSTRAINT "FK_a5a28de3e49e50911669132a753" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.webhook_deliveries
    ADD CONSTRAINT "FK_a6dfaef0dc9687415d6b4648bd4" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.agents
    ADD CONSTRAINT "FK_agents_org" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.role_permissions
    ADD CONSTRAINT "FK_b4599f8b8f548d35850afa2d12c" FOREIGN KEY ("roleId") REFERENCES public.roles("roleId");
ALTER TABLE ONLY public.flow_versions
    ADD CONSTRAINT "FK_b4dde3b2486650dce00bf12f33e" FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE CASCADE;
ALTER TABLE ONLY public.connector_instances
    ADD CONSTRAINT "FK_b633f6ed4d2699ffd1ad8789d5b" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.role_memberships
    ADD CONSTRAINT "FK_b6d85c13d9b27cb9e2e9a2a7da5" FOREIGN KEY ("userId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.role_memberships
    ADD CONSTRAINT "FK_ba5dd4a050c5a60c2fa718d2227" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.billing_event_deliveries
    ADD CONSTRAINT "FK_billing_event_deliveries_organization" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.roles
    ADD CONSTRAINT "FK_c2dfd57bf4046ee8af6e6a92a4b" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.assist_messages
    ADD CONSTRAINT "FK_c4cd7ac3ef722ff594e88171ab3" FOREIGN KEY ("conversationId") REFERENCES public.assist_conversations(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.assist_org_configs
    ADD CONSTRAINT "FK_cb4b52a1a4e7c66f56a08838483" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.connector_instance_usages
    ADD CONSTRAINT "FK_connector_instance_usages_flow" FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE CASCADE;
ALTER TABLE ONLY public.connector_instance_usages
    ADD CONSTRAINT "FK_connector_instance_usages_flowVersion" FOREIGN KEY ("flowVersionId") REFERENCES public.flow_versions("flowVersionId") ON DELETE CASCADE;
ALTER TABLE ONLY public.connector_instance_usages
    ADD CONSTRAINT "FK_connector_instance_usages_instance" FOREIGN KEY ("connectorInstanceId") REFERENCES public.connector_instances("connectorInstanceId") ON DELETE RESTRICT;
ALTER TABLE ONLY public.connector_instance_usages
    ADD CONSTRAINT "FK_connector_instance_usages_modifiedBy" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.connector_instance_usages
    ADD CONSTRAINT "FK_connector_instance_usages_org" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.connector_rate_limits
    ADD CONSTRAINT "FK_crl_connector" FOREIGN KEY ("connectorId") REFERENCES public.connectors("connectorId") ON DELETE CASCADE;
ALTER TABLE ONLY public.users
    ADD CONSTRAINT "FK_d0a7a2958f69cca6fb84143f7a8" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.connectors
    ADD CONSTRAINT "FK_d2200a828cc6fe36ae7ea0b43ce" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.connector_instances
    ADD CONSTRAINT "FK_d2b79462da9d63c0aa25e943800" FOREIGN KEY ("secretRefId") REFERENCES public.secret_refs("secretRefId") ON DELETE RESTRICT;
ALTER TABLE ONLY public.org_vault_recovery_shares
    ADD CONSTRAINT "FK_d2d82230c93da52e496862ead69" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId");
ALTER TABLE ONLY public.assist_platform_configs
    ADD CONSTRAINT "FK_d908c8ba95a1793daa679ebb80b" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.flow_versions
    ADD CONSTRAINT "FK_dbcd1206d4b34589be1837a0ddd" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.flow_secret_bindings
    ADD CONSTRAINT "FK_eb3371cf94efe49703fc4336969" FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE CASCADE;
ALTER TABLE ONLY public.flows
    ADD CONSTRAINT "FK_f221fe8206fd323ccf7d2d30aae" FOREIGN KEY ("basedOnTemplateId") REFERENCES public.templates("templateId") ON DELETE RESTRICT;
ALTER TABLE ONLY public.triggers
    ADD CONSTRAINT "FK_f2cb38b174bed1731b853db08c3" FOREIGN KEY ("signingSecretRefId") REFERENCES public.secret_refs("secretRefId") ON DELETE RESTRICT;
ALTER TABLE ONLY public.refresh_token_sessions
    ADD CONSTRAINT "FK_fb3edf28ac26b2b9fbb123d0dae" FOREIGN KEY ("userId") REFERENCES public.users("userId") ON DELETE CASCADE;
ALTER TABLE ONLY public.flow_dependency_edges
    ADD CONSTRAINT "FK_flow_dependency_edges_org" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE public.flow_run_vertex_results
    ADD CONSTRAINT "FK_flow_run_vertex_results_org" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE public.flow_runs
    ADD CONSTRAINT "FK_flow_runs_actor_user" FOREIGN KEY ("actorUserId") REFERENCES public.users("userId") ON DELETE SET NULL;
ALTER TABLE public.flow_runs
    ADD CONSTRAINT "FK_flow_runs_flow" FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE CASCADE;
ALTER TABLE public.flow_runs
    ADD CONSTRAINT "FK_flow_runs_flowVersionId" FOREIGN KEY ("flowVersionId") REFERENCES public.flow_versions("flowVersionId") ON DELETE SET NULL;
ALTER TABLE public.flow_runs
    ADD CONSTRAINT "FK_flow_runs_org" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE public.flow_runs
    ADD CONSTRAINT "FK_flow_runs_trigger" FOREIGN KEY ("triggerId") REFERENCES public.triggers("triggerId") ON DELETE SET NULL;
ALTER TABLE ONLY public.flow_secret_bindings
    ADD CONSTRAINT "FK_flow_secret_bindings_flowVersion" FOREIGN KEY ("flowVersionId") REFERENCES public.flow_versions("flowVersionId") ON DELETE CASCADE;
ALTER TABLE ONLY public.flows
    ADD CONSTRAINT "FK_flows_agent" FOREIGN KEY ("executionTargetAgentId") REFERENCES public.agents("agentId") ON DELETE RESTRICT;
ALTER TABLE ONLY public.flows
    ADD CONSTRAINT "FK_flows_deletedByUserId" FOREIGN KEY ("deletedByUserId") REFERENCES public.users("userId") ON DELETE SET NULL;
ALTER TABLE ONLY public.org_vault_recovery_shares
    ADD CONSTRAINT "FK_org_vault_recovery_shares_modifiedByUser" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.organization_vaults
    ADD CONSTRAINT "FK_organization_vaults_modifiedByUser" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE public.run_artifacts
    ADD CONSTRAINT "FK_run_artifact_org" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.token_webhook_configs
    ADD CONSTRAINT "FK_token_webhook_configs_organization" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.trigger_poll_cursors
    ADD CONSTRAINT "FK_trigger_poll_cursors_organizationId" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.trigger_poll_cursors
    ADD CONSTRAINT "FK_trigger_poll_cursors_triggerId" FOREIGN KEY ("triggerId") REFERENCES public.triggers("triggerId") ON DELETE CASCADE;
ALTER TABLE ONLY public.triggers
    ADD CONSTRAINT "FK_triggers_polling_secret_ref" FOREIGN KEY ("pollingSecretRefId") REFERENCES public.secret_refs("secretRefId") ON DELETE SET NULL;
ALTER TABLE ONLY public.connector_oauth_apps
    ADD CONSTRAINT "connector_oauth_apps_modifiedByUserId_fkey" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.consent_acknowledgements
    ADD CONSTRAINT "consent_acknowledgements_noticeId_fkey" FOREIGN KEY ("noticeId") REFERENCES public.consent_notices("noticeId") ON DELETE CASCADE;
ALTER TABLE ONLY public.consent_acknowledgements
    ADD CONSTRAINT "consent_acknowledgements_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.conversation_messages
    ADD CONSTRAINT "conversation_messages_conversationId_fkey" FOREIGN KEY ("conversationId") REFERENCES public.conversations("conversationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.assist_undo_snapshots
    ADD CONSTRAINT fk_assist_undo_snapshots_conversation FOREIGN KEY ("conversationId") REFERENCES public.assist_conversations(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.component_integration_minutes
    ADD CONSTRAINT fk_component_integration_minutes_user FOREIGN KEY ("updatedByUserId") REFERENCES public.users("userId") ON DELETE SET NULL;
ALTER TABLE ONLY public.conversations
    ADD CONSTRAINT fk_conversations_flow FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE CASCADE;
ALTER TABLE ONLY public.conversations
    ADD CONSTRAINT fk_conversations_organization FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.credit_limit_states
    ADD CONSTRAINT fk_credit_limit_states_organization FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.org_pro_service_configs
    ADD CONSTRAINT fk_org_pro_service_configs_org FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.pro_service_quote_settings
    ADD CONSTRAINT fk_pro_service_quote_settings_user FOREIGN KEY ("updatedByUserId") REFERENCES public.users("userId") ON DELETE SET NULL;
ALTER TABLE ONLY public.pro_service_quotes
    ADD CONSTRAINT fk_pro_service_quotes_admin FOREIGN KEY ("assignedAdminUserId") REFERENCES public.users("userId") ON DELETE SET NULL;
ALTER TABLE ONLY public.pro_service_quotes
    ADD CONSTRAINT fk_pro_service_quotes_closed FOREIGN KEY ("closedByUserId") REFERENCES public.users("userId") ON DELETE SET NULL;
ALTER TABLE ONLY public.pro_service_quotes
    ADD CONSTRAINT fk_pro_service_quotes_flow FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE SET NULL;
ALTER TABLE ONLY public.pro_service_quotes
    ADD CONSTRAINT fk_pro_service_quotes_org FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.pro_service_quotes
    ADD CONSTRAINT fk_pro_service_quotes_req FOREIGN KEY ("requesterUserId") REFERENCES public.users("userId") ON DELETE RESTRICT;
ALTER TABLE ONLY public.refused_flow_compute
    ADD CONSTRAINT fk_refused_flow_compute_organization FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.template_installs
    ADD CONSTRAINT fk_template_installs_org FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.template_installs
    ADD CONSTRAINT fk_template_installs_template FOREIGN KEY ("templateId") REFERENCES public.templates("templateId") ON DELETE CASCADE;
ALTER TABLE ONLY public.template_ratings
    ADD CONSTRAINT fk_template_ratings_template FOREIGN KEY ("templateId") REFERENCES public.templates("templateId") ON DELETE CASCADE;
ALTER TABLE ONLY public.template_reports
    ADD CONSTRAINT fk_template_reports_org FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.template_reports
    ADD CONSTRAINT fk_template_reports_template FOREIGN KEY ("templateId") REFERENCES public.templates("templateId") ON DELETE CASCADE;
ALTER TABLE ONLY public.flow_diagnoses
    ADD CONSTRAINT "flow_diagnoses_flowId_fkey" FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE CASCADE;
ALTER TABLE ONLY public.flow_diagnoses
    ADD CONSTRAINT "flow_diagnoses_modifiedByUserId_fkey" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.flow_diagnoses
    ADD CONSTRAINT "flow_diagnoses_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.flow_todo_items
    ADD CONSTRAINT "flow_todo_items_completedByUserId_fkey" FOREIGN KEY ("completedByUserId") REFERENCES public.users("userId") ON DELETE SET NULL;
ALTER TABLE ONLY public.flow_todo_items
    ADD CONSTRAINT "flow_todo_items_createdByUserId_fkey" FOREIGN KEY ("createdByUserId") REFERENCES public.users("userId") ON DELETE RESTRICT;
ALTER TABLE ONLY public.flow_todo_items
    ADD CONSTRAINT "flow_todo_items_flowId_fkey" FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE CASCADE;
ALTER TABLE ONLY public.flow_todo_items
    ADD CONSTRAINT "flow_todo_items_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.flows
    ADD CONSTRAINT flows_webhook_secret_ref_id_fkey FOREIGN KEY ("webhookSecretRefId") REFERENCES public.secret_refs("secretRefId");
ALTER TABLE ONLY public.impersonation_elevations
    ADD CONSTRAINT "impersonation_elevations_sessionId_fkey" FOREIGN KEY ("sessionId") REFERENCES public.impersonation_sessions(id) ON DELETE CASCADE;
ALTER TABLE ONLY public.mcp_server_flows
    ADD CONSTRAINT "mcp_server_flows_flowId_fkey" FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE CASCADE;
ALTER TABLE ONLY public.mcp_server_flows
    ADD CONSTRAINT "mcp_server_flows_mcpServerId_fkey" FOREIGN KEY ("mcpServerId") REFERENCES public.mcp_servers("mcpServerId") ON DELETE CASCADE;
ALTER TABLE ONLY public.mcp_server_tool_names
    ADD CONSTRAINT "mcp_server_tool_names_flowId_fkey" FOREIGN KEY ("flowId") REFERENCES public.flows("flowId") ON DELETE CASCADE;
ALTER TABLE ONLY public.mcp_server_tool_names
    ADD CONSTRAINT "mcp_server_tool_names_mcpServerId_fkey" FOREIGN KEY ("mcpServerId") REFERENCES public.mcp_servers("mcpServerId") ON DELETE CASCADE;
ALTER TABLE ONLY public.mcp_servers
    ADD CONSTRAINT "mcp_servers_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.notifications
    ADD CONSTRAINT "notifications_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.notifications
    ADD CONSTRAINT "notifications_userId_fkey" FOREIGN KEY ("userId") REFERENCES public.users("userId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_authorization_codes
    ADD CONSTRAINT "oauth_authorization_codes_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES public.oauth_clients("clientId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_authorization_codes
    ADD CONSTRAINT "oauth_authorization_codes_mcpServerId_fkey" FOREIGN KEY ("mcpServerId") REFERENCES public.mcp_servers("mcpServerId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_authorization_codes
    ADD CONSTRAINT "oauth_authorization_codes_userId_fkey" FOREIGN KEY ("userId") REFERENCES public.users("userId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_clients
    ADD CONSTRAINT "oauth_clients_mcpServerId_fkey" FOREIGN KEY ("mcpServerId") REFERENCES public.mcp_servers("mcpServerId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_clients
    ADD CONSTRAINT "oauth_clients_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_consent_grants
    ADD CONSTRAINT "oauth_consent_grants_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES public.oauth_clients("clientId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_consent_grants
    ADD CONSTRAINT "oauth_consent_grants_mcpServerId_fkey" FOREIGN KEY ("mcpServerId") REFERENCES public.mcp_servers("mcpServerId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_consent_grants
    ADD CONSTRAINT "oauth_consent_grants_userId_fkey" FOREIGN KEY ("userId") REFERENCES public.users("userId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_pending_authorizations
    ADD CONSTRAINT "oauth_pending_authorizations_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES public.oauth_clients("clientId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_pending_authorizations
    ADD CONSTRAINT "oauth_pending_authorizations_mcpServerId_fkey" FOREIGN KEY ("mcpServerId") REFERENCES public.mcp_servers("mcpServerId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_refresh_tokens
    ADD CONSTRAINT "oauth_refresh_tokens_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES public.oauth_clients("clientId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_refresh_tokens
    ADD CONSTRAINT "oauth_refresh_tokens_mcpServerId_fkey" FOREIGN KEY ("mcpServerId") REFERENCES public.mcp_servers("mcpServerId") ON DELETE CASCADE;
ALTER TABLE ONLY public.oauth_refresh_tokens
    ADD CONSTRAINT "oauth_refresh_tokens_userId_fkey" FOREIGN KEY ("userId") REFERENCES public.users("userId") ON DELETE CASCADE;
ALTER TABLE ONLY public.organization_first_owner_claims
    ADD CONSTRAINT "organization_first_owner_claims_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.organization_vault_handovers
    ADD CONSTRAINT "organization_vault_handovers_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.organization_vault_kek_retirements
    ADD CONSTRAINT "organization_vault_kek_retirements_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.organization_vault_operations
    ADD CONSTRAINT "organization_vault_operations_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.organization_vault_run_grants
    ADD CONSTRAINT "organization_vault_run_grants_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.password_link_codes_pending
    ADD CONSTRAINT "password_link_codes_pending_userId_fkey" FOREIGN KEY ("userId") REFERENCES public.users("userId") ON DELETE CASCADE;
ALTER TABLE ONLY public.pending_run_cancel_events
    ADD CONSTRAINT "pending_run_cancel_events_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
ALTER TABLE ONLY public.tier_org_configs
    ADD CONSTRAINT "tier_org_configs_modifiedByUserId_fkey" FOREIGN KEY ("modifiedByUserId") REFERENCES public.users("userId");
ALTER TABLE ONLY public.tier_org_configs
    ADD CONSTRAINT "tier_org_configs_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES public.organizations("organizationId") ON DELETE CASCADE;
GRANT USAGE ON SCHEMA runner_v1 TO kf_runner;
GRANT USAGE ON SCHEMA runner_v1 TO kf_reaper;
REVOKE ALL ON FUNCTION runner_v1.beat_worker(p_worker_id text) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.beat_worker(p_worker_id text) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.claim_next_run(p_worker_id text, p_runner_version text, p_runner_instance_id text, p_nonce uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.claim_next_run(p_worker_id text, p_runner_version text, p_runner_instance_id text, p_nonce uuid) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.claim_of(p_organization_id uuid, p_tier public.run_priority_tier_enum, p_steps jsonb, p_wait boolean, p_worker_id text, p_runner_version text, p_runner_instance_id text, p_nonce text) FROM PUBLIC;
REVOKE ALL ON FUNCTION runner_v1.claimed_run(p_worker_id text, p_nonce uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.claimed_run(p_worker_id text, p_nonce uuid) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.count_waiting_by_tier() FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.count_waiting_by_tier() TO kf_reaper;
REVOKE ALL ON FUNCTION runner_v1.find_stale_running(p_stale_after_s integer) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.find_stale_running(p_stale_after_s integer) TO kf_reaper;
REVOKE ALL ON FUNCTION runner_v1.find_unserviceable_runs(p_worker_stale_after_s integer, p_waiting_for_s integer) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.find_unserviceable_runs(p_worker_stale_after_s integer, p_waiting_for_s integer) TO kf_reaper;
REVOKE ALL ON FUNCTION runner_v1.finish_run(p_flow_run_id uuid, p_nonce uuid, p_status text, p_result jsonb, p_error jsonb, p_ended_ms_ago bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.finish_run(p_flow_run_id uuid, p_nonce uuid, p_status text, p_result jsonb, p_error jsonb, p_ended_ms_ago bigint) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.get_platform_setting(p_key text) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.get_platform_setting(p_key text) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.get_run_for_execution(p_flow_run_id uuid, p_nonce uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.get_run_for_execution(p_flow_run_id uuid, p_nonce uuid) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.get_secret_refs(p_flow_run_id uuid, p_nonce uuid, p_secret_ref_ids uuid[]) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.get_secret_refs(p_flow_run_id uuid, p_nonce uuid, p_secret_ref_ids uuid[]) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.give_back_run(p_flow_run_id uuid, p_nonce uuid, p_as_new_attempt boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.give_back_run(p_flow_run_id uuid, p_nonce uuid, p_as_new_attempt boolean) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.has_room(p_organization_id uuid, p_limit integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION runner_v1.heartbeat(p_flow_run_id uuid, p_nonce uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.heartbeat(p_flow_run_id uuid, p_nonce uuid) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.persist_vertex_config_hashes(p_flow_run_id uuid, p_nonce uuid, p_hashes jsonb) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.persist_vertex_config_hashes(p_flow_run_id uuid, p_nonce uuid, p_hashes jsonb) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.record_first_write(p_flow_run_id uuid, p_nonce uuid, p_harmless boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.record_first_write(p_flow_run_id uuid, p_nonce uuid, p_harmless boolean) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.record_stop(p_flow_run_ids uuid[], p_nonces uuid[]) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.record_stop(p_flow_run_ids uuid[], p_nonces uuid[]) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.register_worker(p_worker_id text, p_tiers text[], p_steps text[], p_runner_version text, p_runner_instance_id text) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.register_worker(p_worker_id text, p_tiers text[], p_steps text[], p_runner_version text, p_runner_instance_id text) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.reset_for_retry(p_flow_run_id uuid, p_nonce uuid, p_seed_outputs jsonb, p_retry_after_ms bigint, p_kept_compute_ms bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.reset_for_retry(p_flow_run_id uuid, p_nonce uuid, p_seed_outputs jsonb, p_retry_after_ms bigint, p_kept_compute_ms bigint) TO kf_runner;
REVOKE ALL ON FUNCTION runner_v1.revalidate_and_fail(p_flow_run_id uuid, p_stale_after_s integer) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.revalidate_and_fail(p_flow_run_id uuid, p_stale_after_s integer) TO kf_reaper;
REVOKE ALL ON FUNCTION runner_v1.revalidate_and_retry(p_flow_run_id uuid, p_stale_after_s integer) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.revalidate_and_retry(p_flow_run_id uuid, p_stale_after_s integer) TO kf_reaper;
REVOKE ALL ON FUNCTION runner_v1.startable_run(p_organization_id uuid, p_tier public.run_priority_tier_enum, p_active boolean, p_steps jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION runner_v1.step_set(p_steps text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION runner_v1.times_lost(p_flow_run_id uuid, p_nonce uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION runner_v1.times_lost(p_flow_run_id uuid, p_nonce uuid) TO kf_runner;
