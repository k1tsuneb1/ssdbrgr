-- очистка схем
RESET SESSION AUTHORIZATION;
RESET ROLE;

DROP SCHEMA IF EXISTS app, ref, audit, stg CASCADE;

-- создание логических схем и изоляция public
CREATE SCHEMA app;
CREATE SCHEMA ref;
CREATE SCHEMA audit;
CREATE SCHEMA stg;

REVOKE ALL ON SCHEMA public, ref, app, stg, audit FROM PUBLIC;

-- ролевая модель, разделение обязанностей и учётные записи
DO $$
BEGIN
    -- групповые роли без права прямого входа (NOLOGIN)
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_reader') THEN
        CREATE ROLE app_reader NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_writer') THEN
        CREATE ROLE app_writer NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_owner') THEN
        CREATE ROLE app_owner NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditor') THEN
        CREATE ROLE auditor NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ddl_admin') THEN
        CREATE ROLE ddl_admin NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dml_admin') THEN
        CREATE ROLE dml_admin NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'security_admin') THEN
        CREATE ROLE security_admin NOLOGIN CREATEROLE;
    END IF;

    -- индивидуальные логин-роли (пользователи)
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'u_reader') THEN
        CREATE USER u_reader WITH PASSWORD '123456';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'u_writer') THEN
        CREATE USER u_writer WITH PASSWORD '123456';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'u_auditor') THEN
        CREATE USER u_auditor WITH PASSWORD '123456';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'u_ddl_admin') THEN
        CREATE USER u_ddl_admin WITH PASSWORD '123456';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'u_dml_admin') THEN
        CREATE USER u_dml_admin WITH PASSWORD '123456';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'u_sec_admin') THEN
        CREATE USER u_sec_admin WITH PASSWORD '123456';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'u_owner') THEN
        CREATE USER u_owner WITH PASSWORD '123456';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'u_reader_spb') THEN
        CREATE USER u_reader_spb WITH PASSWORD '123456';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'u_writer_spb') THEN
        CREATE USER u_writer_spb WITH PASSWORD '123456';
    END IF;
END $$;

-- иерархия и назначение групповых ролей
GRANT app_reader TO app_writer;
GRANT app_owner  TO security_admin;

GRANT app_reader     TO u_reader, u_reader_spb;
GRANT app_writer     TO u_writer, u_writer_spb;
GRANT auditor        TO u_auditor;
GRANT ddl_admin      TO u_ddl_admin;
GRANT dml_admin      TO u_dml_admin;
GRANT security_admin TO u_sec_admin;
GRANT app_owner      TO u_owner;

-- справочная схема (ref) и функция определения активного сегмента
-- языки локализации
CREATE TABLE ref.languages (
    id            SERIAL PRIMARY KEY,
    iso_code      VARCHAR(10) NOT NULL UNIQUE,
    language_name VARCHAR(50) NOT NULL UNIQUE,
    is_active     BOOLEAN NOT NULL DEFAULT true
);

-- тембры и диапазоны голосов
CREATE TABLE ref.voice_types (
    id            SERIAL PRIMARY KEY,
    voice_range   VARCHAR(50) NOT NULL UNIQUE,
    gender_target VARCHAR(20) NOT NULL CHECK (gender_target IN ('Мужской', 'Женский', 'Универсальный')),
    description   VARCHAR(200)
);

-- производственные филиалы (ось сегментации RLS)
CREATE TABLE ref.segment (
    id           SERIAL PRIMARY KEY,
    segment_code VARCHAR(30)  NOT NULL UNIQUE,
    segment_name VARCHAR(100) NOT NULL UNIQUE,
    city         VARCHAR(60)  NOT NULL,
    is_active    BOOLEAN      NOT NULL DEFAULT true
);

-- матрица сопоставления ролей и разрешённых сегментов
CREATE TABLE ref.role_segment_access (
    id         SERIAL PRIMARY KEY,
    role_name  NAME        NOT NULL,
    segment_id INT         NOT NULL REFERENCES ref.segment(id) ON DELETE CASCADE,
    is_default BOOLEAN     NOT NULL DEFAULT false,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (role_name, segment_id)
);

CREATE UNIQUE INDEX idx_role_segment_default
    ON ref.role_segment_access(role_name)
    WHERE is_default = true;

-- матрица разрешённых временных привилегий (Just-In-Time Access)
CREATE TABLE ref.jit_role_operations (
    id               SERIAL PRIMARY KEY,
    role_name        NAME        NOT NULL,
    operation_name   VARCHAR(50) NOT NULL,
    max_duration_min INT         NOT NULL DEFAULT 30 CHECK (max_duration_min > 0),
    description      TEXT,
    UNIQUE (role_name, operation_name)
);

-- наполнение справочников
INSERT INTO ref.languages (id, iso_code, language_name, is_active) VALUES
    (1,  'ru-RU', 'Русский',                    true),
    (2,  'en-US', 'Английский (США)',           true),
    (3,  'en-GB', 'Английский (Великобритания)', true),
    (4,  'ja-JP', 'Японский',                   true),
    (5,  'ko-KR', 'Корейский',                  true),
    (6,  'fr-FR', 'Французский',                true),
    (7,  'de-DE', 'Немецкий',                   true),
    (8,  'es-ES', 'Испанский',                  true),
    (9,  'zh-CN', 'Китайский (упрощенный)',     true),
    (10, 'it-IT', 'Итальянский',                true);

INSERT INTO ref.voice_types (id, voice_range, gender_target, description) VALUES
    (1,  'Бас-профундо',                'Мужской',       'Очень низкий, плотный и густой тембр'),
    (2,  'Баритон драматический',       'Мужской',       'Мощный, зрелый голос для боевиков и драмы'),
    (3,  'Баритон лирический',          'Мужской',       'Мягкий, универсальный для широкого круга ролей'),
    (4,  'Тенор драматический',         'Мужской',       'Высокий мужской голос с яркой экспрессией'),
    (5,  'Тенор лирический',            'Мужской',       'Юношеский, чистый звонкий голос'),
    (6,  'Контральто',                  'Женский',       'Самый низкий и глубокий женский тембр'),
    (7,  'Меццо-сопрано драматическое', 'Женский',       'Плотный голос для волевых героинь'),
    (8,  'Меццо-сопрано лирическое',    'Женский',       'Бархатистый, универсальный женский тембр'),
    (9,  'Колоратурное сопрано',        'Женский',       'Очень звонкий, высокий девичий голос'),
    (10, 'Детский / Травести',          'Универсальный', 'Голоса детей до 12 лет или озвучка мальчиков');

INSERT INTO ref.segment (id, segment_code, segment_name, city, is_active) VALUES
    (1, 'MSK_CINEMA', 'Филиал Москва (Кино и сериалы)',           'Москва',          true),
    (2, 'SPB_GAMES',  'Филиал Санкт-Петербург (Видеоигры и анимация)', 'Санкт-Петербург', true),
    (3, 'REG_TV',     'Филиал Екатеринбург (ТВ-эфир и трейлеры)', 'Екатеринбург',    true);

INSERT INTO ref.role_segment_access (role_name, segment_id, is_default) VALUES
    ('u_reader',     1, true),
    ('u_writer',     1, true),
    ('u_writer',     3, false),
    ('u_reader_spb', 2, true),
    ('u_writer_spb', 2, true);

INSERT INTO ref.jit_role_operations (role_name, operation_name, max_duration_min, description) VALUES
    ('app_writer', 'DELETE_CONTRACT', 30, 'Временное право на удаление договоров с актёрами (app.contracts)'),
    ('app_writer', 'DELETE_PROJECT',  15, 'Временное право на удаление проектов дубляжа (app.projects)');

SELECT setval(pg_get_serial_sequence('ref.languages',   'id'), (SELECT MAX(id) FROM ref.languages));
SELECT setval(pg_get_serial_sequence('ref.voice_types', 'id'), (SELECT MAX(id) FROM ref.voice_types));
SELECT setval(pg_get_serial_sequence('ref.segment',     'id'), (SELECT MAX(id) FROM ref.segment));

-- функция определения активного сегмента (GUC с проверкой прав + резервный путь по роли)
CREATE OR REPLACE FUNCTION app.current_segment_id()
RETURNS INT
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = app, ref, pg_catalog
AS $$
DECLARE
    v_raw_guc TEXT;
    v_guc_seg INT;
    v_def_seg INT;
BEGIN
    v_raw_guc := NULLIF(current_setting('app.segment_id', true), '');
    IF v_raw_guc IS NOT NULL THEN
        BEGIN
            v_guc_seg := v_raw_guc::INT;
        EXCEPTION WHEN OTHERS THEN
            RETURN NULL;
        END;

        IF EXISTS (
            SELECT 1
            FROM ref.role_segment_access rsa
            JOIN ref.segment s ON s.id = rsa.segment_id
            WHERE rsa.segment_id = v_guc_seg
              AND s.is_active = true
              AND (
                  rsa.role_name = session_user
                  OR pg_has_role(session_user, rsa.role_name, 'member')
              )
        ) THEN
            RETURN v_guc_seg;
        ELSE
            RETURN NULL;
        END IF;
    END IF;

    SELECT rsa.segment_id INTO v_def_seg
    FROM ref.role_segment_access rsa
    JOIN ref.segment s ON s.id = rsa.segment_id
    WHERE rsa.is_default = true
      AND s.is_active = true
      AND (
          rsa.role_name = session_user
          OR pg_has_role(session_user, rsa.role_name, 'member')
      )
    LIMIT 1;

    RETURN v_def_seg;
END;
$$;


-- таблицы прикладной (app), буферной (stg) и аудиторской (audit) схем
-- заказчики (кинопрокатчики, стриминговые сервисы)
CREATE TABLE app.clients (
    id              SERIAL PRIMARY KEY,
    segment_id      INT          NOT NULL DEFAULT app.current_segment_id() REFERENCES ref.segment(id) ON DELETE RESTRICT,
    company_name    VARCHAR(150) NOT NULL UNIQUE,
    legal_type      VARCHAR(20)  NOT NULL CHECK (legal_type IN ('ООО', 'АО', 'ПАО', 'ИП')),
    inn             VARCHAR(12)  NOT NULL UNIQUE CHECK (inn ~ '^\d{10}$|^\d{12}$'),
    corporate_email VARCHAR(100) NOT NULL UNIQUE CHECK (corporate_email ~ '^[^@]+@[^@]+\.[^@]+$'),
    is_nda_signed   BOOLEAN      NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- представители заказчиков
CREATE TABLE app.client_representatives (
    id                 SERIAL PRIMARY KEY,
    segment_id         INT          NOT NULL DEFAULT app.current_segment_id() REFERENCES ref.segment(id) ON DELETE RESTRICT,
    client_id          INT          NOT NULL REFERENCES app.clients(id) ON DELETE CASCADE,
    last_name          VARCHAR(60)  NOT NULL,
    first_name         VARCHAR(60)  NOT NULL,
    patronymic         VARCHAR(60),
    job_title          VARCHAR(80)  NOT NULL,
    work_email         VARCHAR(100) NOT NULL UNIQUE CHECK (work_email ~ '^[^@]+@[^@]+\.[^@]+$'),
    work_phone         VARCHAR(20)  NOT NULL CHECK (work_phone ~ '^\+7\d{10}$'),
    is_primary_contact BOOLEAN      NOT NULL DEFAULT false
);

-- штатные сотрудники студии
CREATE TABLE app.staff (
    id             SERIAL PRIMARY KEY,
    segment_id     INT           NOT NULL DEFAULT app.current_segment_id() REFERENCES ref.segment(id) ON DELETE RESTRICT,
    last_name      VARCHAR(60)   NOT NULL,
    first_name     VARCHAR(60)   NOT NULL,
    patronymic     VARCHAR(60),
    role_type      VARCHAR(30)   NOT NULL CHECK (role_type IN ('Режиссер', 'Звукорежиссер', 'Укладчик_текста', 'Переводчик', 'Продюсер')),
    email          VARCHAR(100)  NOT NULL UNIQUE CHECK (email ~ '^[^@]+@[^@]+\.[^@]+$'),
    phone_number   VARCHAR(20)   NOT NULL CHECK (phone_number ~ '^\+7\d{10}$'),
    salary_monthly NUMERIC(10,2) NOT NULL CHECK (salary_monthly >= 0),
    is_active      BOOLEAN       NOT NULL DEFAULT true
);

-- проекты дубляжа
CREATE TABLE app.projects (
    id                 SERIAL PRIMARY KEY,
    segment_id         INT           NOT NULL DEFAULT app.current_segment_id() REFERENCES ref.segment(id) ON DELETE RESTRICT,
    client_id          INT           NOT NULL REFERENCES app.clients(id) ON DELETE RESTRICT,
    title              VARCHAR(150)  NOT NULL,
    target_language_id INT           NOT NULL REFERENCES ref.languages(id),
    project_format     VARCHAR(30)   NOT NULL CHECK (project_format IN ('Полный_метр', 'Сериал', 'Видеоигра', 'Трейлер', 'Анимация')),
    budget_rub         NUMERIC(12,2) NOT NULL CHECK (budget_rub >= 0),
    deadline_date      DATE          NOT NULL,
    status             VARCHAR(30)   NOT NULL DEFAULT 'Запланирован'
                       CHECK (status IN ('Запланирован', 'Кастинг', 'Запись', 'Сведение', 'Завершен', 'Отменен'))
);

-- актёры дубляжа
CREATE TABLE app.actors (
    id                   SERIAL PRIMARY KEY,
    segment_id           INT           NOT NULL DEFAULT app.current_segment_id() REFERENCES ref.segment(id) ON DELETE RESTRICT,
    last_name            VARCHAR(60)   NOT NULL,
    first_name           VARCHAR(60)   NOT NULL,
    patronymic           VARCHAR(60),
    stage_name           VARCHAR(80),
    gender               VARCHAR(1)    NOT NULL CHECK (gender IN ('М', 'Ж')),
    voice_type_id        INT           NOT NULL REFERENCES ref.voice_types(id),
    phone_number         VARCHAR(20)   NOT NULL CHECK (phone_number ~ '^\+7\d{10}$'),
    email                VARCHAR(100)  NOT NULL UNIQUE CHECK (email ~ '^[^@]+@[^@]+\.[^@]+$'),
    standard_hourly_rate NUMERIC(10,2) NOT NULL CHECK (standard_hourly_rate > 0)
);

-- персонажи проектов
CREATE TABLE app.characters (
    id                SERIAL PRIMARY KEY,
    segment_id        INT          NOT NULL DEFAULT app.current_segment_id() REFERENCES ref.segment(id) ON DELETE RESTRICT,
    project_id        INT          NOT NULL REFERENCES app.projects(id) ON DELETE CASCADE,
    assigned_actor_id INT          REFERENCES app.actors(id) ON DELETE SET NULL,
    character_name    VARCHAR(100) NOT NULL,
    role_type         VARCHAR(30)  NOT NULL CHECK (role_type IN ('Главная', 'Второстепенная', 'Эпизодическая', 'Губёжка')),
    voice_type_id     INT          NOT NULL REFERENCES ref.voice_types(id),
    replicas_count    INT          NOT NULL DEFAULT 0 CHECK (replicas_count >= 0),
    casting_status    VARCHAR(30)  NOT NULL DEFAULT 'На_рассмотрении'
                      CHECK (casting_status IN ('На_рассмотрении', 'Утвержден', 'Отклонен'))
);

-- студийные смены записи
CREATE TABLE app.recording_sessions (
    id                SERIAL PRIMARY KEY,
    segment_id        INT         NOT NULL DEFAULT app.current_segment_id() REFERENCES ref.segment(id) ON DELETE RESTRICT,
    character_id      INT         NOT NULL REFERENCES app.characters(id) ON DELETE CASCADE,
    sound_engineer_id INT         NOT NULL REFERENCES app.staff(id) ON DELETE RESTRICT,
    director_id       INT         NOT NULL REFERENCES app.staff(id) ON DELETE RESTRICT,
    studio_room       INT         NOT NULL CHECK (studio_room BETWEEN 1 AND 10),
    start_time        TIMESTAMPTZ NOT NULL,
    end_time          TIMESTAMPTZ NOT NULL,
    session_status    VARCHAR(25) NOT NULL DEFAULT 'Запланирована'
                      CHECK (session_status IN ('Запланирована', 'Идет_запись', 'Завершена', 'Отменена')),
    CONSTRAINT chk_session_times CHECK (
        end_time > start_time
        AND (end_time - start_time) BETWEEN INTERVAL '30 minutes' AND INTERVAL '8 hours'
    )
);

-- договоры с актёрами
CREATE TABLE app.contracts (
    id                  SERIAL PRIMARY KEY,
    segment_id          INT           NOT NULL DEFAULT app.current_segment_id() REFERENCES ref.segment(id) ON DELETE RESTRICT,
    contract_number     VARCHAR(50)   NOT NULL UNIQUE,
    project_id          INT           NOT NULL REFERENCES app.projects(id) ON DELETE RESTRICT,
    actor_id            INT           NOT NULL REFERENCES app.actors(id) ON DELETE RESTRICT,
    hourly_rate         NUMERIC(10,2) NOT NULL CHECK (hourly_rate > 0),
    total_hours_planned INT           NOT NULL CHECK (total_hours_planned > 0),
    is_active           BOOLEAN       NOT NULL DEFAULT true
);

-- буфер импорта сырых монтажных листов (stg)
CREATE TABLE stg.raw_script_import (
    id                BIGSERIAL PRIMARY KEY,
    project_title_raw VARCHAR(150),
    character_raw     VARCHAR(100),
    timecode_in       VARCHAR(20),
    timecode_out      VARCHAR(20),
    dialogue_text     TEXT,
    imported_at       TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

-- подсистема аудита и временных привилегий (audit)
CREATE TABLE audit.login_log (
    id         BIGSERIAL PRIMARY KEY,
    login_time TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    username   VARCHAR(63) NOT NULL,
    client_ip  INET
);

CREATE TABLE audit.function_calls (
    id            BIGSERIAL PRIMARY KEY,
    call_time     TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    function_name VARCHAR(100) NOT NULL,
    caller_role   VARCHAR(63)  NOT NULL DEFAULT session_user,
    input_params  JSONB,
    success       BOOLEAN      NOT NULL,
    error_message TEXT
);

CREATE TABLE audit.row_change_log (
    log_id       BIGSERIAL PRIMARY KEY,
    table_schema VARCHAR(63) NOT NULL,
    table_name   VARCHAR(63) NOT NULL,
    record_id    INT         NOT NULL,
    operation    VARCHAR(10) NOT NULL CHECK (operation IN ('UPDATE', 'DELETE')),
    changed_by   VARCHAR(63) NOT NULL DEFAULT session_user,
    segment_id   INT,
    changed_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    client_ip    INET        DEFAULT COALESCE(inet_client_addr(), '127.0.0.1'::inet),
    old_data     JSONB       NOT NULL,
    new_data     JSONB
);

CREATE TABLE audit.row_change_log_archive (
    log_id       BIGINT PRIMARY KEY,
    table_schema VARCHAR(63) NOT NULL,
    table_name   VARCHAR(63) NOT NULL,
    record_id    INT         NOT NULL,
    operation    VARCHAR(10) NOT NULL CHECK (operation IN ('UPDATE', 'DELETE')),
    changed_by   VARCHAR(63) NOT NULL,
    segment_id   INT,
    changed_at   TIMESTAMPTZ NOT NULL,
    client_ip    INET,
    old_data     JSONB       NOT NULL,
    new_data     JSONB,
    archived_at  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE audit.temp_access_log (
    log_id       BIGSERIAL PRIMARY KEY,
    request_time TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    caller_role  VARCHAR(63) NOT NULL DEFAULT session_user,
    operation    TEXT        NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);

-- заполнение контрольными тестовыми данными (с распределением по филиалам)
INSERT INTO app.clients (id, segment_id, company_name, legal_type, inn, corporate_email, is_nda_signed) VALUES
    (1,  1, 'ООО "Кинопоиск"',           'ООО', '7710888011',   'content@kinopoisk.ru',   true),
    (2,  1, 'ООО "Иви.ру"',              'ООО', '7723624180',   'licenses@ivi.ru',        true),
    (3,  1, 'ООО "Кинопоказ-Вольга"',    'ООО', '7709823450',   'dub@volgafilm.ru',       true),
    (4,  3, 'АО "Первый Канал"',         'АО',  '7718013968',   'purchase@1tv.ru',        false),
    (5,  1, 'ООО "Экспонента Фильм"',    'ООО', '7703712399',   'info@exponenta.ru',      true),
    (6,  2, 'ООО "Старт Медиа"',         'ООО', '7703434567',   'acquisitions@start.ru',  true),
    (7,  2, 'ООО "Централ Партнершип"',  'ООО', '7704206580',   'sound@centpart.ru',      true),
    (8,  3, 'ООО "Атмосфера Кино"',      'ООО', '9704098123',   'distrib@atmosfera.ru',   false),
    (9,  2, 'ООО "Руссобит Локализация"', 'ООО', '7705987110',  'games@russobit.ru',      true),
    (10, 3, 'ИП Смирнов А. Б.',          'ИП',  '772098765432', 'smirnov_indie@mail.ru',  false);

INSERT INTO app.client_representatives (id, segment_id, client_id, last_name, first_name, patronymic, job_title, work_email, work_phone, is_primary_contact) VALUES
    (1,  1, 1,  'Васильев',  'Артем',   'Игоревич',     'Руководитель отдела дубляжа', 'a.vasiliev@kinopoisk.ru', '+79011000001', true),
    (2,  1, 2,  'Морозова',  'Елена',   'Сергеевна',    'Продюсер локализации',        'e.morozova@ivi.ru',       '+79011000002', true),
    (3,  1, 3,  'Дмитриев',  'Павел',   'Андреевич',    'Менеджер по закупкам',        'p.dmitriev@volgafilm.ru', '+79011000003', true),
    (4,  3, 4,  'Кузнецова', 'Ольга',   'Владимировна', 'Главный редактор эфира',      'o.kuznetsova@1tv.ru',     '+79011000004', true),
    (5,  1, 5,  'Белов',     'Михаил',  'Николаевич',   'Технический координатор',     'm.belov@exponenta.ru',    '+79011000005', false),
    (6,  2, 6,  'Чернова',   'Анна',    'Олеговна',     'Ведущий продюсер платформы',  'a.chernova@start.ru',     '+79011000006', true),
    (7,  2, 7,  'Соколов',   'Денис',   'Вадимович',    'Директор кинопрокатного отдела', 'd.sokolov@centpart.ru', '+79011000007', true),
    (8,  3, 8,  'Иванов',    'Игорь',   'Геннадьевич',  'Куратор релизов',             'i.ivanov@atmosfera.ru',   '+79011000008', true),
    (9,  2, 9,  'Захаров',   'Семен',   'Ильич',        'Продюсер озвучания видеоигр', 's.zakharov@russobit.ru',  '+79011000009', true),
    (10, 3, 10, 'Смирнов',   'Алексей', 'Борисович',    'Генеральный продюсер',        'smirnov_prod@mail.ru',    '+79011000010', true);

INSERT INTO app.staff (id, segment_id, last_name, first_name, patronymic, role_type, email, phone_number, salary_monthly, is_active) VALUES
    (1,  1, 'Ярославцев', 'Андрей',  'Викторович',     'Режиссер',        'a.yaroslavtsev@studio-dub.ru', '+79161000001', 180000.00, true),
    (2,  2, 'Борзунов',   'Алексей', 'Алексеевич',     'Режиссер',        'a.borzunov@studio-dub.ru',     '+79161000002', 175000.00, true),
    (3,  1, 'Григорьев',  'Сергей',  'Михайлович',     'Звукорежиссер',   's.grigoriev@studio-dub.ru',    '+79161000003', 140000.00, true),
    (4,  2, 'Тарасов',    'Илья',    'Павлович',       'Звукорежиссер',   'i.tarasov@studio-dub.ru',      '+79161000004', 135000.00, true),
    (5,  1, 'Воронова',   'Татьяна', 'Евгеньевна',     'Укладчик_текста', 't.voronova@studio-dub.ru',     '+79161000005', 110000.00, true),
    (6,  2, 'Ковалев',    'Роман',   'Сергеевич',      'Укладчик_текста', 'r.kovalev@studio-dub.ru',      '+79161000006',  95000.00, true),
    (7,  1, 'Филиппова',  'Наталья', 'Аркадьевна',     'Переводчик',      'n.filippova@studio-dub.ru',    '+79161000007', 115000.00, true),
    (8,  3, 'Штейн',      'Эдуард',  'Маркович',       'Переводчик',      'e.stein@studio-dub.ru',        '+79161000008', 105000.00, true),
    (9,  1, 'Мельникова', 'Ирина',   'Борисовна',      'Продюсер',        'i.melnikova@studio-dub.ru',    '+79161000009', 210000.00, true),
    (10, 2, 'Орлов',      'Виталий', 'Константинович', 'Звукорежиссер',   'v.orlov@studio-dub.ru',        '+79161000010', 125000.00, true);

INSERT INTO app.projects (id, segment_id, client_id, title, target_language_id, project_format, budget_rub, deadline_date, status) VALUES
    (1,  1, 1,  'Дюна: Часть Вторая',            1, 'Полный_метр', 1850000.00, '2026-11-20', 'Запись'),
    (2,  1, 2,  'Игра в кальмара (2 сезон)',      1, 'Сериал',      3200000.00, '2026-12-01', 'Кастинг'),
    (3,  1, 3,  'Джон Уик 5',                     1, 'Полный_метр', 2100000.00, '2026-10-30', 'Запись'),
    (4,  3, 4,  'Аббатство Даунтон',              1, 'Сериал',      4500000.00, '2026-12-31', 'Сведение'),
    (5,  1, 5,  'Анатомия падения',               1, 'Полный_метр',  950000.00, '2026-10-15', 'Завершен'),
    (6,  2, 6,  'Кибердетектив 2088',             1, 'Видеоигра',   5600000.00, '2027-02-15', 'Запись'),
    (7,  2, 7,  'Мальчик и птица',                1, 'Анимация',    1300000.00, '2026-09-30', 'Завершен'),
    (8,  3, 8,  'Охотники на привидений: Тизер',  1, 'Трейлер',      150000.00, '2026-10-05', 'Завершен'),
    (9,  2, 9,  'Ведьмак: Дополнение',            1, 'Видеоигра',   2800000.00, '2027-01-20', 'Кастинг'),
    (10, 3, 10, 'Таинственный остров',            1, 'Полный_метр',  600000.00, '2026-11-10', 'Запланирован');

INSERT INTO app.actors (id, segment_id, last_name, first_name, patronymic, stage_name, gender, voice_type_id, phone_number, email, standard_hourly_rate) VALUES
    (1,  1, 'Кузнецов',   'Всеволод',  'Борисович',   'Всеволод Кузнецов', 'М', 2, '+79261000001', 'vkuznetsov@dubbing.ru',    8500.00),
    (2,  1, 'Антоник',    'Владимир',  'Владимирович', NULL,               'М', 1, '+79261000002', 'vantonik@dubbing.ru',      9000.00),
    (3,  1, 'Чонишвили',  'Сергей',    'Ножериевич',   NULL,               'М', 1, '+79261000003', 'schonishvili@dubbing.ru', 11000.00),
    (4,  1, 'Зубкова',    'Нина',      'Алексеевна',   NULL,               'Ж', 7, '+79261000004', 'nzubkova@dubbing.ru',      6500.00),
    (5,  1, 'Гаврилин',   'Александр', 'Олегович',     NULL,               'М', 4, '+79261000005', 'agavrilin@dubbing.ru',     7500.00),
    (6,  2, 'Иващенко',   'Петр',      'Александрович', 'Петр Гланц',      'М', 3, '+79261000006', 'pglanz@dubbing.ru',        8000.00),
    (7,  2, 'Бархударов', 'Владимир',  'Сергеевич',    NULL,               'М', 5, '+79261000007', 'vbarkhudarov@dubbing.ru',  5500.00),
    (8,  3, 'Дахненко',   'Василий',   'Владимирович', NULL,               'М', 3, '+79261000008', 'vdahnenko@dubbing.ru',     7000.00),
    (9,  1, 'Саркисова',  'Марианна',  'Геннадьевна',  NULL,               'Ж', 8, '+79261000009', 'msarkisova@dubbing.ru',    6000.00),
    (10, 2, 'Котов',      'Даниил',    'Игоревич',     NULL,               'М', 5, '+79261000010', 'dkotov@dubbing.ru',        4500.00);

INSERT INTO app.characters (id, segment_id, project_id, assigned_actor_id, character_name, role_type, voice_type_id, replicas_count, casting_status) VALUES
    (1,  1, 1, 5,    'Пол Атрейдес',       'Главная',        4,  380, 'Утвержден'),
    (2,  1, 1, 2,    'Герни Халлек',       'Второстепенная', 1,  140, 'Утвержден'),
    (3,  1, 1, 9,    'Леди Джессика',      'Главная',        8,  290, 'Утвержден'),
    (4,  1, 2, 6,    'Сон Ки Хун (456)',   'Главная',        3,  510, 'Утвержден'),
    (5,  1, 3, 1,    'Джон Уик',           'Главная',        2,  180, 'Утвержден'),
    (6,  1, 3, 3,    'Маркиз де Грамон',   'Главная',        1,  210, 'Утвержден'),
    (7,  1, 5, 4,    'Сандра Войтер',      'Главная',        7,  420, 'Утвержден'),
    (8,  2, 6, 6,    'Детектив Рид',       'Главная',        3, 1200, 'Утвержден'),
    (9,  2, 7, 10,   'Махито Маки',        'Главная',        5,  260, 'Утвержден'),
    (10, 2, 9, NULL, 'Командир гарнизона', 'Эпизодическая',  2,   45, 'На_рассмотрении');

INSERT INTO app.recording_sessions (id, segment_id, character_id, sound_engineer_id, director_id, studio_room, start_time, end_time, session_status) VALUES
    (1,  1, 1, 3,  1, 1, '2026-10-01 12:00:00+05', '2026-10-01 16:00:00+05', 'Завершена'),
    (2,  1, 1, 3,  1, 1, '2026-10-03 12:00:00+05', '2026-10-03 16:00:00+05', 'Завершена'),
    (3,  1, 2, 4,  1, 2, '2026-10-04 10:00:00+05', '2026-10-04 14:00:00+05', 'Завершена'),
    (4,  1, 3, 3,  1, 1, '2026-10-05 11:00:00+05', '2026-10-05 15:00:00+05', 'Завершена'),
    (5,  1, 4, 10, 2, 3, '2026-10-12 10:00:00+05', '2026-10-12 15:00:00+05', 'Запланирована'),
    (6,  1, 5, 3,  1, 2, '2026-10-06 12:00:00+05', '2026-10-06 16:00:00+05', 'Завершена'),
    (7,  1, 6, 4,  1, 2, '2026-10-07 12:00:00+05', '2026-10-07 16:00:00+05', 'Завершена'),
    (8,  1, 7, 3,  2, 1, '2026-09-20 12:00:00+05', '2026-09-20 17:00:00+05', 'Завершена'),
    (9,  2, 8, 10, 2, 4, '2026-10-15 14:00:00+05', '2026-10-15 19:00:00+05', 'Идет_запись'),
    (10, 2, 9, 4,  1, 3, '2026-09-15 13:00:00+05', '2026-09-15 16:00:00+05', 'Завершена');

INSERT INTO app.contracts (id, segment_id, contract_number, project_id, actor_id, hourly_rate, total_hours_planned, is_active) VALUES
    (1,  1, 'ДОГ-2026/01-КУЗ', 3, 1,  8500.00, 10, true),
    (2,  1, 'ДОГ-2026/02-АНТ', 1, 2,  9000.00,  6, true),
    (3,  1, 'ДОГ-2026/03-ЧОН', 3, 3, 11000.00,  8, true),
    (4,  1, 'ДОГ-2026/04-ЗУБ', 5, 4,  6500.00, 12, false),
    (5,  1, 'ДОГ-2026/05-ГАВ', 1, 5,  7500.00, 16, true),
    (6,  1, 'ДОГ-2026/06-ГЛА', 2, 6,  8000.00, 25, true),
    (7,  2, 'ДОГ-2026/07-ГЛА', 6, 6,  8000.00, 40, true),
    (8,  3, 'ДОГ-2026/08-БАР', 4, 7,  5500.00, 30, true),
    (9,  1, 'ДОГ-2026/09-САР', 1, 9,  6000.00, 12, true),
    (10, 2, 'ДОГ-2026/10-КОТ', 7, 10, 4500.00,  8, false);

INSERT INTO stg.raw_script_import (id, project_title_raw, character_raw, timecode_in, timecode_out, dialogue_text) VALUES
    (1, 'Dune 2 (RAW)', 'Paul Atreides',  '00:14:22:05', '00:14:25:12', 'Я вижу бесконечное множество вариантов будущего...'),
    (2, 'Dune 2 (RAW)', 'Gurney Halleck', '00:14:26:00', '00:14:28:18', 'И в скольких из них мы побеждаем?');

-- Синхронизация счётчиков последовательностей
SELECT setval(pg_get_serial_sequence('app.clients',                'id'), (SELECT MAX(id) FROM app.clients));
SELECT setval(pg_get_serial_sequence('app.client_representatives', 'id'), (SELECT MAX(id) FROM app.client_representatives));
SELECT setval(pg_get_serial_sequence('app.staff',                  'id'), (SELECT MAX(id) FROM app.staff));
SELECT setval(pg_get_serial_sequence('app.projects',               'id'), (SELECT MAX(id) FROM app.projects));
SELECT setval(pg_get_serial_sequence('app.actors',                 'id'), (SELECT MAX(id) FROM app.actors));
SELECT setval(pg_get_serial_sequence('app.characters',             'id'), (SELECT MAX(id) FROM app.characters));
SELECT setval(pg_get_serial_sequence('app.recording_sessions',     'id'), (SELECT MAX(id) FROM app.recording_sessions));
SELECT setval(pg_get_serial_sequence('app.contracts',              'id'), (SELECT MAX(id) FROM app.contracts));
SELECT setval(pg_get_serial_sequence('stg.raw_script_import',      'id'), (SELECT MAX(id) FROM stg.raw_script_import));

-- индексы (базовые fk, сегментные покрывающие для rls и журналы аудита)
-- базовые индексы на внешние ключи и фильтрацию
CREATE INDEX idx_client_reps_client_id ON app.client_representatives(client_id);
CREATE INDEX idx_staff_role            ON app.staff(role_type);
CREATE INDEX idx_projects_client       ON app.projects(client_id);
CREATE INDEX idx_projects_status       ON app.projects(status);
CREATE INDEX idx_actors_voice          ON app.actors(voice_type_id);
CREATE INDEX idx_characters_project    ON app.characters(project_id);
CREATE INDEX idx_characters_actor      ON app.characters(assigned_actor_id);
CREATE INDEX idx_sessions_character    ON app.recording_sessions(character_id);
CREATE INDEX idx_sessions_time         ON app.recording_sessions(start_time);
CREATE INDEX idx_contracts_proj_actor  ON app.contracts(project_id, actor_id);

-- композитные и покрывающие индексы с ведущим segment_id (оптимизация RLS)
CREATE INDEX idx_clients_seg_nda             ON app.clients(segment_id, is_nda_signed);
CREATE INDEX idx_client_reps_seg_client      ON app.client_representatives(segment_id, client_id);
CREATE INDEX idx_staff_seg_role              ON app.staff(segment_id, role_type, is_active);
CREATE INDEX idx_projects_seg_status         ON app.projects(segment_id, status);
CREATE INDEX idx_projects_seg_client         ON app.projects(segment_id, client_id);
CREATE INDEX idx_projects_seg_status_deadline ON app.projects(segment_id, status, deadline_date);
CREATE INDEX idx_projects_seg_format_budget  ON app.projects(segment_id, project_format) INCLUDE (budget_rub);
CREATE INDEX idx_actors_seg_voice            ON app.actors(segment_id, voice_type_id);
CREATE INDEX idx_characters_seg_project      ON app.characters(segment_id, project_id);
CREATE INDEX idx_sessions_seg_time           ON app.recording_sessions(segment_id, start_time);
CREATE INDEX idx_contracts_seg_proj_actor    ON app.contracts(segment_id, project_id, actor_id);
CREATE INDEX idx_contracts_seg_active_proj   ON app.contracts(segment_id, is_active, project_id) INCLUDE (hourly_rate, total_hours_planned);

-- индексы журналов аудита и JIT-доступа
CREATE INDEX idx_func_calls_time             ON audit.function_calls(call_time);
CREATE INDEX idx_func_calls_caller           ON audit.function_calls(caller_role);
CREATE INDEX idx_func_calls_func             ON audit.function_calls(function_name);
CREATE INDEX idx_row_change_log_changed_at   ON audit.row_change_log(changed_at);
CREATE INDEX idx_row_change_log_table_rec    ON audit.row_change_log(table_name, record_id);
CREATE INDEX idx_row_change_log_actor        ON audit.row_change_log(changed_by);
CREATE INDEX idx_row_change_archive_archived ON audit.row_change_log_archive(archived_at);
CREATE INDEX idx_row_change_archive_changed  ON audit.row_change_log_archive(changed_at);
CREATE INDEX idx_temp_access_log_time        ON audit.temp_access_log(request_time);
CREATE INDEX idx_temp_access_log_caller      ON audit.temp_access_log(caller_role, operation);
CREATE INDEX idx_temp_access_log_expires     ON audit.temp_access_log(expires_at);

-- функции безопасности, аудита, контекста и jit-привилегий
-- регистрация подключения пользователя к БД
CREATE OR REPLACE FUNCTION audit.log_session_start()
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_catalog
AS $$
BEGIN
    INSERT INTO audit.login_log (login_time, username, client_ip)
    VALUES (
        CURRENT_TIMESTAMP,
        session_user,
        COALESCE(inet_client_addr(), '127.0.0.1'::inet)
    );
END;
$$;

-- унифицированное логирование вызовов доверенных процедур
CREATE OR REPLACE FUNCTION audit.log_function_call(
    p_function_name VARCHAR,
    p_input_params  JSONB,
    p_success       BOOLEAN,
    p_error_message TEXT DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_catalog
AS $$
BEGIN
    INSERT INTO audit.function_calls (
        call_time, function_name, caller_role, input_params, success, error_message
    )
    VALUES (
        CURRENT_TIMESTAMP, p_function_name, session_user, p_input_params, p_success, p_error_message
    );
END;
$$;

-- детерминированное маскирование ПДн и SHA-256 хэширование финансовых полей
CREATE OR REPLACE FUNCTION audit.fn_mask_sensitive_fields(p_table_name TEXT, p_row JSONB)
RETURNS JSONB
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
    v_res JSONB := p_row;
    v_val TEXT;
BEGIN
    IF p_row IS NULL THEN
        RETURN NULL;
    END IF;

    IF p_table_name = 'staff' THEN
        IF v_res ? 'salary_monthly' AND v_res->>'salary_monthly' IS NOT NULL THEN
            v_val := v_res->>'salary_monthly';
            v_res := jsonb_set(v_res, '{salary_monthly}', to_jsonb('sha256:' || encode(sha256(convert_to(v_val, 'UTF8')), 'hex')));
        END IF;
        IF v_res ? 'phone_number' AND v_res->>'phone_number' IS NOT NULL THEN
            v_val := v_res->>'phone_number';
            v_res := jsonb_set(v_res, '{phone_number}', to_jsonb(left(v_val, 2) || '******' || right(v_val, 4)));
        END IF;
        IF v_res ? 'email' AND v_res->>'email' IS NOT NULL THEN
            v_val := v_res->>'email';
            v_res := jsonb_set(v_res, '{email}', to_jsonb(left(v_val, 1) || '***@' || split_part(v_val, '@', 2)));
        END IF;

    ELSIF p_table_name = 'contracts' THEN
        IF v_res ? 'hourly_rate' AND v_res->>'hourly_rate' IS NOT NULL THEN
            v_val := v_res->>'hourly_rate';
            v_res := jsonb_set(v_res, '{hourly_rate}', to_jsonb('sha256:' || encode(sha256(convert_to(v_val, 'UTF8')), 'hex')));
        END IF;

    ELSIF p_table_name = 'clients' THEN
        IF v_res ? 'inn' AND v_res->>'inn' IS NOT NULL THEN
            v_val := v_res->>'inn';
            v_res := jsonb_set(v_res, '{inn}', to_jsonb(left(v_val, 4) || repeat('*', GREATEST(length(v_val) - 4, 0))));
        END IF;
        IF v_res ? 'corporate_email' AND v_res->>'corporate_email' IS NOT NULL THEN
            v_val := v_res->>'corporate_email';
            v_res := jsonb_set(v_res, '{corporate_email}', to_jsonb(left(v_val, 1) || '***@' || split_part(v_val, '@', 2)));
        END IF;
    END IF;

    RETURN v_res;
END;
$$;

-- универсальная триггерная функция аудита изменений строк
CREATE OR REPLACE FUNCTION audit.fn_log_row_change()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_catalog
AS $$
DECLARE
    v_old_masked JSONB;
    v_new_masked JSONB;
    v_record_id  INT;
    v_segment_id INT;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW IS NOT DISTINCT FROM OLD THEN
            RETURN NEW;
        END IF;
        v_record_id  := OLD.id;
        v_segment_id := COALESCE(NEW.segment_id, OLD.segment_id);
        v_old_masked := audit.fn_mask_sensitive_fields(TG_TABLE_NAME, to_jsonb(OLD));
        v_new_masked := audit.fn_mask_sensitive_fields(TG_TABLE_NAME, to_jsonb(NEW));

        INSERT INTO audit.row_change_log (
            table_schema, table_name, record_id, operation, changed_by,
            segment_id, changed_at, client_ip, old_data, new_data
        )
        VALUES (
            TG_TABLE_SCHEMA, TG_TABLE_NAME, v_record_id, 'UPDATE', session_user,
            v_segment_id, CURRENT_TIMESTAMP, COALESCE(inet_client_addr(), '127.0.0.1'::inet),
            v_old_masked, v_new_masked
        );
        RETURN NEW;

    ELSIF TG_OP = 'DELETE' THEN
        v_record_id  := OLD.id;
        v_segment_id := OLD.segment_id;
        v_old_masked := audit.fn_mask_sensitive_fields(TG_TABLE_NAME, to_jsonb(OLD));

        INSERT INTO audit.row_change_log (
            table_schema, table_name, record_id, operation, changed_by,
            segment_id, changed_at, client_ip, old_data, new_data
        )
        VALUES (
            TG_TABLE_SCHEMA, TG_TABLE_NAME, v_record_id, 'DELETE', session_user,
            v_segment_id, CURRENT_TIMESTAMP, COALESCE(inet_client_addr(), '127.0.0.1'::inet),
            v_old_masked, NULL
        );
        RETURN OLD;
    END IF;

    RETURN NULL;
END;
$$;

-- регламентное архивирование записей журнала изменений старше N дней
CREATE OR REPLACE FUNCTION audit.backup_audit_logs(days_interval INT)
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit, pg_catalog
AS $$
DECLARE
    v_moved_count INT := 0;
    v_params      JSONB;
    v_err_msg     TEXT;
BEGIN
    v_params := jsonb_build_object('days_interval', days_interval);

    IF days_interval IS NULL OR days_interval < 0 THEN
        v_err_msg := 'Параметр days_interval должен быть целым неотрицательным числом';
        PERFORM audit.log_function_call('backup_audit_logs', v_params, false, v_err_msg);
        RAISE EXCEPTION '%', v_err_msg USING ERRCODE = '22023';
    END IF;

    WITH moved_rows AS (
        DELETE FROM audit.row_change_log
        WHERE changed_at < CURRENT_TIMESTAMP - make_interval(days => days_interval)
        RETURNING log_id, table_schema, table_name, record_id, operation, changed_by,
                  segment_id, changed_at, client_ip, old_data, new_data
    )
    INSERT INTO audit.row_change_log_archive (
        log_id, table_schema, table_name, record_id, operation, changed_by,
        segment_id, changed_at, client_ip, old_data, new_data, archived_at
    )
    SELECT
        log_id, table_schema, table_name, record_id, operation, changed_by,
        segment_id, changed_at, client_ip, old_data, new_data, CURRENT_TIMESTAMP
    FROM moved_rows;

    GET DIAGNOSTICS v_moved_count = ROW_COUNT;

    PERFORM audit.log_function_call(
        'backup_audit_logs',
        jsonb_build_object('days_interval', days_interval, 'archived_rows', v_moved_count),
        true,
        NULL
    );
    RETURN v_moved_count;
END;
$$;

-- установка транзакционного контекста сессии (SET LOCAL)
CREATE OR REPLACE FUNCTION app.set_session_ctx(p_segment_id INT, p_actor_id INT DEFAULT NULL)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, ref, audit, pg_temp, pg_catalog
AS $$
DECLARE
    v_caller     NAME := session_user;
    v_params     JSONB;
    v_err_msg    TEXT;
    v_has_access BOOLEAN := false;
BEGIN
    v_params := jsonb_build_object('segment_id', p_segment_id, 'actor_id', p_actor_id, 'caller', v_caller);

    IF p_segment_id IS NULL OR NOT EXISTS (
        SELECT 1 FROM ref.segment WHERE id = p_segment_id AND is_active = true
    ) THEN
        v_err_msg := format('Сегмент ID=%s не существует или деактивирован', p_segment_id);
        PERFORM audit.log_function_call('set_session_ctx', v_params, false, v_err_msg);
        RAISE EXCEPTION '%', v_err_msg USING ERRCODE = '22023';
    END IF;

    SELECT EXISTS (
        SELECT 1 FROM ref.role_segment_access rsa
        WHERE rsa.segment_id = p_segment_id
          AND (rsa.role_name = v_caller OR pg_has_role(v_caller, rsa.role_name, 'member'))
    ) INTO v_has_access;

    IF NOT v_has_access
       AND NOT pg_has_role(v_caller, 'auditor', 'member')
       AND NOT pg_has_role(v_caller, 'app_owner', 'member') THEN
        v_err_msg := format('Доступ запрещен: роль "%s" не имеет прав на сегмент ID=%s', v_caller, p_segment_id);
        PERFORM audit.log_function_call('set_session_ctx', v_params, false, v_err_msg);
        RAISE EXCEPTION '%', v_err_msg USING ERRCODE = '42501';
    END IF;

    IF p_actor_id IS NOT NULL THEN
        IF NOT EXISTS (
            SELECT 1 FROM app.staff WHERE id = p_actor_id AND segment_id = p_segment_id AND is_active = true
        ) THEN
            v_err_msg := format('Сотрудник ID=%s не найден в сегменте ID=%s или неактивен', p_actor_id, p_segment_id);
            PERFORM audit.log_function_call('set_session_ctx', v_params, false, v_err_msg);
            RAISE EXCEPTION '%', v_err_msg USING ERRCODE = '23503';
        END IF;
    END IF;

    EXECUTE format('SET LOCAL app.segment_id = %L', p_segment_id);
    EXECUTE format('SET LOCAL app.actor_id = %L', COALESCE(p_actor_id::TEXT, ''));
    PERFORM audit.log_function_call('set_session_ctx', v_params, true, NULL);
    RETURN TRUE;
END;
$$;

-- точечное повышение привилегий: обновление закрытого профиля актёра
CREATE OR REPLACE FUNCTION app.fn_update_actor_profile(
    p_actor_id            INT,
    p_phone_number        VARCHAR,
    p_email               VARCHAR,
    p_standard_hourly_rate NUMERIC
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, ref, audit, pg_temp, pg_catalog
AS $$
DECLARE
    v_params  JSONB;
    v_err_msg TEXT;
BEGIN
    v_params := jsonb_build_object(
        'actor_id', p_actor_id,
        'phone_number', p_phone_number,
        'email', p_email,
        'standard_hourly_rate', p_standard_hourly_rate
    );

    IF NOT EXISTS (SELECT 1 FROM app.actors WHERE id = p_actor_id) THEN
        v_err_msg := format('Актер с ID=%s не найден', p_actor_id);
        PERFORM audit.log_function_call('fn_update_actor_profile', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN FALSE;
    END IF;

    IF p_phone_number !~ '^\+7\d{10}$' THEN
        v_err_msg := 'Неверный формат телефона. Требуется: +7XXXXXXXXXX';
        PERFORM audit.log_function_call('fn_update_actor_profile', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN FALSE;
    END IF;

    IF p_email !~ '^[^@]+@[^@]+\.[^@]+$' THEN
        v_err_msg := 'Неверный формат адреса электронной почты';
        PERFORM audit.log_function_call('fn_update_actor_profile', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN FALSE;
    END IF;

    IF p_standard_hourly_rate <= 0 THEN
        v_err_msg := 'Почасовая ставка должна быть больше 0';
        PERFORM audit.log_function_call('fn_update_actor_profile', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN FALSE;
    END IF;

    UPDATE app.actors
    SET phone_number         = p_phone_number,
        email                = p_email,
        standard_hourly_rate = p_standard_hourly_rate
    WHERE id = p_actor_id;

    PERFORM audit.log_function_call('fn_update_actor_profile', v_params, true, NULL);
    RETURN TRUE;
EXCEPTION WHEN OTHERS THEN
    PERFORM audit.log_function_call('fn_update_actor_profile', v_params, false, SQLERRM);
    RAISE WARNING 'Исключение при обновлении профиля актера: %', SQLERRM;
    RETURN FALSE;
END;
$$;

-- точечное повышение привилегий: заключение договора с антидемпинговой проверкой
CREATE OR REPLACE FUNCTION app.fn_create_actor_contract(
    p_contract_number VARCHAR,
    p_project_id      INT,
    p_actor_id        INT,
    p_hourly_rate     NUMERIC,
    p_total_hours     INT
)
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, ref, audit, pg_temp, pg_catalog
AS $$
DECLARE
    v_params          JSONB;
    v_err_msg         TEXT;
    v_proj_status     VARCHAR(30);
    v_proj_segment    INT;
    v_actor_rate      NUMERIC(10,2);
    v_new_contract_id INT;
BEGIN
    v_params := jsonb_build_object(
        'contract_number', p_contract_number,
        'project_id', p_project_id,
        'actor_id', p_actor_id,
        'hourly_rate', p_hourly_rate,
        'total_hours', p_total_hours
    );

    IF p_hourly_rate <= 0 OR p_total_hours <= 0 THEN
        v_err_msg := 'Ставка и запланированное время должны быть строго больше нуля';
        PERFORM audit.log_function_call('fn_create_actor_contract', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN NULL;
    END IF;

    IF EXISTS (SELECT 1 FROM app.contracts WHERE contract_number = p_contract_number) THEN
        v_err_msg := format('Договор с номером "%s" уже зарегистрирован в системе', p_contract_number);
        PERFORM audit.log_function_call('fn_create_actor_contract', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN NULL;
    END IF;

    SELECT status, segment_id INTO v_proj_status, v_proj_segment
    FROM app.projects WHERE id = p_project_id;

    IF NOT FOUND THEN
        v_err_msg := format('Проект с ID=%s не существует', p_project_id);
        PERFORM audit.log_function_call('fn_create_actor_contract', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN NULL;
    END IF;

    IF NOT pg_has_role(session_user, 'app_owner', 'member')
       AND v_proj_segment IS DISTINCT FROM app.current_segment_id() THEN
        v_err_msg := format('Доступ запрещен: проект ID=%s относится к чужому сегменту', p_project_id);
        PERFORM audit.log_function_call('fn_create_actor_contract', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN NULL;
    END IF;

    IF v_proj_status IN ('Завершен', 'Отменен') THEN
        v_err_msg := format('Нельзя заключить договор для проекта в статусе "%s"', v_proj_status);
        PERFORM audit.log_function_call('fn_create_actor_contract', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN NULL;
    END IF;

    SELECT standard_hourly_rate INTO v_actor_rate FROM app.actors WHERE id = p_actor_id;
    IF NOT FOUND THEN
        v_err_msg := format('Актер с ID=%s не найден', p_actor_id);
        PERFORM audit.log_function_call('fn_create_actor_contract', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN NULL;
    END IF;

    IF p_hourly_rate < (v_actor_rate * 0.8) THEN
        v_err_msg := format(
            'Демпинг запрещен: ставка %s руб. ниже допустимого минимума актера (%s руб.)',
            p_hourly_rate, (v_actor_rate * 0.8)
        );
        PERFORM audit.log_function_call('fn_create_actor_contract', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN NULL;
    END IF;

    INSERT INTO app.contracts (segment_id, contract_number, project_id, actor_id, hourly_rate, total_hours_planned, is_active)
    VALUES (v_proj_segment, p_contract_number, p_project_id, p_actor_id, p_hourly_rate, p_total_hours, true)
    RETURNING id INTO v_new_contract_id;

    PERFORM audit.log_function_call('fn_create_actor_contract', v_params, true, NULL);
    RETURN v_new_contract_id;
EXCEPTION WHEN OTHERS THEN
    PERFORM audit.log_function_call('fn_create_actor_contract', v_params, false, SQLERRM);
    RAISE WARNING 'Исключение при заключении договора: %', SQLERRM;
    RETURN NULL;
END;
$$;

-- точечное повышение привилегий: финализация и закрытие проекта
CREATE OR REPLACE FUNCTION app.fn_close_project(p_project_id INT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, ref, audit, pg_temp, pg_catalog
AS $$
DECLARE
    v_params            JSONB;
    v_err_msg           TEXT;
    v_status            VARCHAR(30);
    v_unapproved_count  INT;
    v_open_sessions_cnt INT;
BEGIN
    v_params := jsonb_build_object('project_id', p_project_id);

    SELECT status INTO v_status FROM app.projects WHERE id = p_project_id;
    IF NOT FOUND THEN
        v_err_msg := format('Проект с ID=%s не существует', p_project_id);
        PERFORM audit.log_function_call('fn_close_project', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN FALSE;
    END IF;

    IF v_status = 'Завершен' THEN
        v_err_msg := 'Проект уже находится в статусе "Завершен"';
        PERFORM audit.log_function_call('fn_close_project', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN FALSE;
    END IF;

    IF v_status = 'Отменен' THEN
        v_err_msg := 'Невозможно завершить проект, который был отменен';
        PERFORM audit.log_function_call('fn_close_project', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN FALSE;
    END IF;

    SELECT COUNT(*) INTO v_unapproved_count
    FROM app.characters
    WHERE project_id = p_project_id
      AND (assigned_actor_id IS NULL OR casting_status != 'Утвержден');

    IF v_unapproved_count > 0 THEN
        v_err_msg := format('Проект не готов к закрытию: %s персонаж(ей) без утвержденных актеров', v_unapproved_count);
        PERFORM audit.log_function_call('fn_close_project', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN FALSE;
    END IF;

    SELECT COUNT(*) INTO v_open_sessions_cnt
    FROM app.recording_sessions rs
    JOIN app.characters c ON rs.character_id = c.id
    WHERE c.project_id = p_project_id
      AND rs.session_status IN ('Запланирована', 'Идет_запись');

    IF v_open_sessions_cnt > 0 THEN
        v_err_msg := format('Нельзя закрыть проект: есть незавершенные смены записи (%s шт.)', v_open_sessions_cnt);
        PERFORM audit.log_function_call('fn_close_project', v_params, false, v_err_msg);
        RAISE WARNING 'Ошибка валидации: %', v_err_msg;
        RETURN FALSE;
    END IF;

    UPDATE app.projects  SET status    = 'Завершен' WHERE id         = p_project_id;
    UPDATE app.contracts SET is_active = false      WHERE project_id = p_project_id;

    PERFORM audit.log_function_call('fn_close_project', v_params, true, NULL);
    RETURN TRUE;
EXCEPTION WHEN OTHERS THEN
    PERFORM audit.log_function_call('fn_close_project', v_params, false, SQLERRM);
    RAISE WARNING 'Исключение при закрытии проекта: %', SQLERRM;
    RETURN FALSE;
END;
$$;

-- система временных привилегий (Just-In-Time Access)
CREATE OR REPLACE FUNCTION app.request_temp_privilege(operation_name TEXT, duration_min INT)
RETURNS TIMESTAMPTZ
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, ref, audit, pg_temp, pg_catalog
AS $$
DECLARE
    v_caller       NAME := session_user;
    v_op           TEXT := upper(trim(COALESCE(operation_name, '')));
    v_max_dur      INT;
    v_request_time TIMESTAMPTZ;
    v_expires_at   TIMESTAMPTZ;
    v_params       JSONB;
    v_err_msg      TEXT;
BEGIN
    v_params := jsonb_build_object('caller_role', v_caller, 'operation_name', v_op, 'duration_min', duration_min);

    IF v_op = '' THEN
        v_err_msg := 'Наименование операции не может быть пустым';
        PERFORM audit.log_function_call('request_temp_privilege', v_params, false, v_err_msg);
        RAISE EXCEPTION '%', v_err_msg USING ERRCODE = '22023';
    END IF;

    IF duration_min IS NULL OR duration_min <= 0 THEN
        v_err_msg := 'Длительность временной привилегии (duration_min) должна быть больше 0 минут';
        PERFORM audit.log_function_call('request_temp_privilege', v_params, false, v_err_msg);
        RAISE EXCEPTION '%', v_err_msg USING ERRCODE = '22023';
    END IF;

    SELECT jro.max_duration_min INTO v_max_dur
    FROM ref.jit_role_operations jro
    WHERE jro.operation_name = v_op
      AND (jro.role_name = v_caller OR pg_has_role(v_caller, jro.role_name, 'member'))
    LIMIT 1;

    IF NOT FOUND THEN
        v_err_msg := format('Доступ запрещён: операция "%s" не разрешена для роли "%s"', v_op, v_caller);
        PERFORM audit.log_function_call('request_temp_privilege', v_params, false, v_err_msg);
        RAISE EXCEPTION '%', v_err_msg USING ERRCODE = '42501';
    END IF;

    IF duration_min > v_max_dur THEN
        v_err_msg := format('Превышен максимальный срок привилегии "%s": запрошено %s мин., допустимо до %s мин.', v_op, duration_min, v_max_dur);
        PERFORM audit.log_function_call('request_temp_privilege', v_params, false, v_err_msg);
        RAISE EXCEPTION '%', v_err_msg USING ERRCODE = '22023';
    END IF;

    v_request_time := clock_timestamp();
    v_expires_at   := v_request_time + make_interval(mins => duration_min);

    INSERT INTO audit.temp_access_log (request_time, caller_role, operation, expires_at)
    VALUES (v_request_time, v_caller, v_op, v_expires_at);

    PERFORM audit.log_function_call(
        'request_temp_privilege',
        v_params || jsonb_build_object('expires_at', v_expires_at),
        true,
        NULL
    );

    PERFORM set_config('app.temp_privilege_op', v_op, false);
    PERFORM set_config('app.temp_privilege_until', v_expires_at::TEXT, false);

    RETURN v_expires_at;
END;
$$;

CREATE OR REPLACE FUNCTION app.check_temp_privilege(p_operation TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, audit, pg_temp, pg_catalog
AS $$
DECLARE
    v_caller    NAME := session_user;
    v_op        TEXT := upper(trim(COALESCE(p_operation, '')));
    v_raw_op    TEXT;
    v_raw_until TEXT;
    v_until     TIMESTAMPTZ;
BEGIN
    v_raw_op    := NULLIF(current_setting('app.temp_privilege_op', true), '');
    v_raw_until := NULLIF(current_setting('app.temp_privilege_until', true), '');

    IF v_raw_op IS NULL OR v_raw_until IS NULL OR v_raw_op <> v_op THEN
        RETURN FALSE;
    END IF;

    BEGIN
        v_until := v_raw_until::TIMESTAMPTZ;
    EXCEPTION WHEN OTHERS THEN
        RETURN FALSE;
    END;

    IF clock_timestamp() > v_until THEN
        RETURN FALSE;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM audit.temp_access_log tal
        WHERE tal.caller_role = v_caller
          AND tal.operation   = v_op
          AND tal.expires_at  = v_until
          AND tal.expires_at >= clock_timestamp()
    ) THEN
        RETURN FALSE;
    END IF;

    RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION app.fn_guard_jit_delete()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = app, audit, pg_temp, pg_catalog
AS $$
DECLARE
    v_caller      NAME := session_user;
    v_required_op TEXT := TG_ARGV[0];
    v_until       TEXT;
BEGIN
    IF pg_has_role(v_caller, 'app_owner', 'member')
       OR pg_has_role(v_caller, 'dml_admin', 'member') THEN
        RETURN OLD;
    END IF;

    IF NOT app.check_temp_privilege(v_required_op) THEN
        v_until := COALESCE(NULLIF(current_setting('app.temp_privilege_until', true), ''), 'не установлена');
        RAISE EXCEPTION
            'Доступ запрещён (JIT Access): для операции "%" требуется активная временная привилегия через app.request_temp_privilege() (app.temp_privilege_until = %)',
            v_required_op, v_until
            USING ERRCODE = '42501';
    END IF;

    RETURN OLD;
END;
$$;

-- триггеры аудита изменений и защиты критического удаления (jit)
CREATE TRIGGER trg_row_change_staff
    AFTER UPDATE OR DELETE ON app.staff
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_row_change();

CREATE TRIGGER trg_row_change_contracts
    AFTER UPDATE OR DELETE ON app.contracts
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_row_change();

CREATE TRIGGER trg_row_change_clients
    AFTER UPDATE OR DELETE ON app.clients
    FOR EACH ROW
    EXECUTE FUNCTION audit.fn_log_row_change();

CREATE TRIGGER trg_jit_delete_contracts
    BEFORE DELETE ON app.contracts
    FOR EACH ROW
    EXECUTE FUNCTION app.fn_guard_jit_delete('DELETE_CONTRACT');

CREATE TRIGGER trg_jit_delete_projects
    BEFORE DELETE ON app.projects
    FOR EACH ROW
    EXECUTE FUNCTION app.fn_guard_jit_delete('DELETE_PROJECT');

-- безопасные представления (updatable view и security barrier view)
CREATE OR REPLACE VIEW app.v_staff_working
WITH (security_invoker = true) AS
SELECT
    id,
    last_name,
    first_name,
    patronymic,
    role_type,
    email,
    is_active,
    segment_id
FROM app.staff
WHERE is_active = true
WITH LOCAL CHECK OPTION;

CREATE OR REPLACE VIEW app.v_segment_projects_summary
WITH (security_barrier = true, security_invoker = true) AS
SELECT
    segment_id,
    project_format,
    COUNT(*)::INT AS projects_count,
    SUM(budget_rub)::NUMERIC(14,2) AS total_budget_rub,
    ROUND(AVG(budget_rub), 2)::NUMERIC(12,2) AS avg_budget_rub,
    COUNT(*) FILTER (WHERE status IN ('Кастинг', 'Запись', 'Сведение'))::INT AS active_projects_count
FROM app.projects
GROUP BY segment_id, project_format;

-- владение объектами, матрица привилегий, cls и default privileges
-- передача владения доменными и аудиторскими объектами роли app_owner
ALTER TABLE ref.languages               OWNER TO app_owner;
ALTER TABLE ref.voice_types             OWNER TO app_owner;
ALTER TABLE ref.segment                 OWNER TO app_owner;
ALTER TABLE ref.role_segment_access     OWNER TO app_owner;
ALTER TABLE ref.jit_role_operations     OWNER TO app_owner;
ALTER TABLE app.clients                 OWNER TO app_owner;
ALTER TABLE app.client_representatives  OWNER TO app_owner;
ALTER TABLE app.staff                   OWNER TO app_owner;
ALTER TABLE app.projects                OWNER TO app_owner;
ALTER TABLE app.actors                  OWNER TO app_owner;
ALTER TABLE app.characters              OWNER TO app_owner;
ALTER TABLE app.recording_sessions      OWNER TO app_owner;
ALTER TABLE app.contracts               OWNER TO app_owner;
ALTER TABLE stg.raw_script_import       OWNER TO app_owner;
ALTER TABLE audit.login_log             OWNER TO app_owner;
ALTER TABLE audit.function_calls        OWNER TO app_owner;
ALTER TABLE audit.row_change_log        OWNER TO app_owner;
ALTER TABLE audit.row_change_log_archive OWNER TO app_owner;
ALTER TABLE audit.temp_access_log       OWNER TO app_owner;

ALTER VIEW app.v_staff_working            OWNER TO app_owner;
ALTER VIEW app.v_segment_projects_summary OWNER TO app_owner;

ALTER FUNCTION audit.log_session_start()                              OWNER TO app_owner;
ALTER FUNCTION audit.log_function_call(VARCHAR, JSONB, BOOLEAN, TEXT) OWNER TO app_owner;
ALTER FUNCTION audit.fn_mask_sensitive_fields(TEXT, JSONB)            OWNER TO app_owner;
ALTER FUNCTION audit.fn_log_row_change()                              OWNER TO app_owner;
ALTER FUNCTION audit.backup_audit_logs(INT)                           OWNER TO app_owner;
ALTER FUNCTION app.current_segment_id()                               OWNER TO app_owner;
ALTER FUNCTION app.set_session_ctx(INT, INT)                          OWNER TO app_owner;
ALTER FUNCTION app.fn_update_actor_profile(INT, VARCHAR, VARCHAR, NUMERIC) OWNER TO app_owner;
ALTER FUNCTION app.fn_create_actor_contract(VARCHAR, INT, INT, NUMERIC, INT) OWNER TO app_owner;
ALTER FUNCTION app.fn_close_project(INT)                              OWNER TO app_owner;
ALTER FUNCTION app.request_temp_privilege(TEXT, INT)                  OWNER TO app_owner;
ALTER FUNCTION app.check_temp_privilege(TEXT)                         OWNER TO app_owner;
ALTER FUNCTION app.fn_guard_jit_delete()                              OWNER TO app_owner;

-- глобальный запрет для PUBLIC
REVOKE ALL ON ALL TABLES    IN SCHEMA ref, app, stg, audit FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA ref, app, stg, audit FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ref, app, stg, audit FROM PUBLIC;

-- разрешаем PUBLIC только фиксацию старта сессии
GRANT USAGE ON SCHEMA audit TO PUBLIC;
GRANT EXECUTE ON FUNCTION audit.log_session_start() TO PUBLIC;

-- права app_owner
GRANT ALL PRIVILEGES ON SCHEMA ref, app, stg TO app_owner;
GRANT ALL PRIVILEGES ON ALL TABLES    IN SCHEMA ref, app, stg TO app_owner;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA ref, app, stg TO app_owner;

-- права app_reader
GRANT USAGE  ON SCHEMA ref, app, stg TO app_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA ref, app, stg TO app_reader;
REVOKE ALL ON TABLE ref.role_segment_access, ref.jit_role_operations FROM app_reader;

-- права app_writer (наследует app_reader)
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA app, stg TO app_writer;
GRANT INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA app, stg TO app_writer;
REVOKE ALL ON TABLE ref.role_segment_access, ref.jit_role_operations FROM app_writer;

-- колоночные ограничения (CLS) на app.actors и app.staff
REVOKE ALL PRIVILEGES ON TABLE app.actors FROM PUBLIC, app_reader, app_writer, u_reader, u_writer, u_reader_spb, u_writer_spb;
GRANT SELECT (id, segment_id, last_name, first_name, patronymic, stage_name, gender, voice_type_id)
    ON TABLE app.actors TO app_reader, app_writer;

REVOKE UPDATE ON TABLE app.staff FROM app_writer;
GRANT UPDATE (last_name, first_name, patronymic, role_type, email, is_active)
    ON TABLE app.staff TO app_writer;

-- права на безопасные представления
REVOKE ALL ON TABLE app.v_staff_working, app.v_segment_projects_summary FROM PUBLIC, app_reader, app_writer;
GRANT SELECT ON TABLE app.v_staff_working, app.v_segment_projects_summary TO app_reader, app_writer, auditor;
GRANT UPDATE (last_name, first_name, patronymic, role_type, email, is_active)
    ON TABLE app.v_staff_working TO app_writer;

-- права auditor (сквозное чтение аудита, справочников и прикладных таблиц под RLS)
GRANT USAGE  ON SCHEMA audit, ref, app TO auditor;
GRANT SELECT ON ALL TABLES IN SCHEMA audit, ref, app TO auditor;
REVOKE ALL ON ALL TABLES IN SCHEMA audit FROM app_reader, app_writer;

-- права ролей разделения обязанностей (ddl_admin, dml_admin, security_admin)
GRANT USAGE, CREATE ON SCHEMA ref, app, stg, audit TO ddl_admin;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA ref, app, stg, audit TO ddl_admin;
REVOKE SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ref, app, stg, audit FROM ddl_admin;

GRANT USAGE ON SCHEMA ref, app, stg TO dml_admin;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES    IN SCHEMA ref, app, stg TO dml_admin;
GRANT USAGE, SELECT, UPDATE         ON ALL SEQUENCES IN SCHEMA ref, app, stg TO dml_admin;
REVOKE CREATE ON SCHEMA app, ref, stg, audit FROM dml_admin;

REVOKE SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA app, ref, stg, audit FROM security_admin;
REVOKE CREATE ON SCHEMA app, ref, stg, audit FROM security_admin;
GRANT EXECUTE ON FUNCTION audit.log_session_start() TO security_admin;

-- права на исполнение функций (EXECUTE)
GRANT EXECUTE ON FUNCTION audit.log_function_call(VARCHAR, JSONB, BOOLEAN, TEXT) TO app_writer, app_reader, app_owner;
GRANT EXECUTE ON FUNCTION audit.backup_audit_logs(INT)                           TO auditor, app_owner;
GRANT EXECUTE ON FUNCTION app.current_segment_id()                               TO app_reader, app_writer, auditor, app_owner, dml_admin;
GRANT EXECUTE ON FUNCTION app.set_session_ctx(INT, INT)                          TO app_reader, app_writer, auditor, app_owner;
GRANT EXECUTE ON FUNCTION app.fn_update_actor_profile(INT, VARCHAR, VARCHAR, NUMERIC) TO app_writer;
GRANT EXECUTE ON FUNCTION app.fn_create_actor_contract(VARCHAR, INT, INT, NUMERIC, INT) TO app_writer;
GRANT EXECUTE ON FUNCTION app.fn_close_project(INT)                              TO app_writer;
GRANT EXECUTE ON FUNCTION app.request_temp_privilege(TEXT, INT)                  TO app_writer, app_reader, app_owner;
GRANT EXECUTE ON FUNCTION app.check_temp_privilege(TEXT)                         TO app_writer, app_reader, app_owner, dml_admin;

-- привилегии по умолчанию (DEFAULT PRIVILEGES)
ALTER DEFAULT PRIVILEGES FOR ROLE postgres  IN SCHEMA app, ref, stg GRANT SELECT ON TABLES TO app_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres  IN SCHEMA app, stg      GRANT INSERT, UPDATE, DELETE ON TABLES TO app_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres  IN SCHEMA app, stg      GRANT USAGE, SELECT ON SEQUENCES TO app_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres  IN SCHEMA audit         GRANT SELECT ON TABLES TO auditor;

ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA app, ref, stg GRANT SELECT ON TABLES TO app_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA app, stg      GRANT INSERT, UPDATE, DELETE ON TABLES TO app_writer;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA app, stg      GRANT USAGE, SELECT ON SEQUENCES TO app_writer;

-- построчная изоляция данных (enable + force rls и оптимизированные политики)
DO $$
DECLARE
    v_tbl    TEXT;
    v_tables TEXT[] := ARRAY[
        'clients', 'client_representatives', 'staff', 'projects',
        'actors', 'characters', 'recording_sessions', 'contracts'
    ];
BEGIN
    FOREACH v_tbl IN ARRAY v_tables LOOP
        EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', v_tbl);
        EXECUTE format('ALTER TABLE app.%I FORCE ROW LEVEL SECURITY', v_tbl);

        -- сквозной просмотр всех филиалов для auditor
        EXECUTE format($pol$
            CREATE POLICY pol_%s_auditor_select ON app.%I
                FOR SELECT
                TO auditor
                USING (true)
        $pol$, v_tbl, v_tbl);

        -- чтение только своего активного сегмента для прикладных ролей (InitPlan кэширование)
        EXECUTE format($pol$
            CREATE POLICY pol_%s_select ON app.%I
                FOR SELECT
                TO app_reader, app_writer
                USING (segment_id = (SELECT app.current_segment_id()))
        $pol$, v_tbl, v_tbl);

        -- вставка строго в свой активный сегмент
        EXECUTE format($pol$
            CREATE POLICY pol_%s_insert ON app.%I
                FOR INSERT
                TO app_writer
                WITH CHECK (segment_id = (SELECT app.current_segment_id()))
        $pol$, v_tbl, v_tbl);

        -- обновление в рамках своего сегмента с запретом кросс-сегментного переноса
        EXECUTE format($pol$
            CREATE POLICY pol_%s_update ON app.%I
                FOR UPDATE
                TO app_writer
                USING (segment_id = (SELECT app.current_segment_id()))
                WITH CHECK (segment_id = (SELECT app.current_segment_id()))
        $pol$, v_tbl, v_tbl);

        -- удаление только записей своего сегмента
        EXECUTE format($pol$
            CREATE POLICY pol_%s_delete ON app.%I
                FOR DELETE
                TO app_writer
                USING (segment_id = (SELECT app.current_segment_id()))
        $pol$, v_tbl, v_tbl);

        -- административный доступ владельца и dml_admin (работа SECURITY DEFINER-функций)
        EXECUTE format($pol$
            CREATE POLICY pol_%s_owner_all ON app.%I
                FOR ALL
                TO app_owner, dml_admin
                USING (true)
                WITH CHECK (true)
        $pol$, v_tbl, v_tbl);
    END LOOP;
END $$;