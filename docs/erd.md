# Структура базы данных

На диаграмме показаны основные таблицы PostgreSQL и связи между ними. Первичные и внешние ключи используют целочисленные автоинкрементные идентификаторы.

```mermaid
erDiagram
    USER ||--o{ ASSET : owns
    USER ||--o{ SCAN : initiates
    USER ||--o{ REMEDIATION_TASK : assigned_to
    USER ||--o{ REPORT : generates
    ASSET ||--o{ VULNERABILITY : has
    CVE ||--o{ VULNERABILITY : describes
    SCAN o|--o{ VULNERABILITY : discovers
    VULNERABILITY ||--o{ REMEDIATION_TASK : tracked_by

    USER {
        int id PK
        string email UK
        string password_hash
        string full_name
        enum role
        boolean is_active
    }
    ASSET {
        int id PK
        string name
        enum type
        string ip_address
        enum environment
        int criticality
        int owner_id FK
    }
    SCAN {
        int id PK
        string name
        enum type
        enum status
        datetime started_at
        datetime finished_at
        int initiated_by_id FK
    }
    CVE {
        int id PK
        string cve_id UK
        string title
        decimal cvss_score
        enum severity
        boolean exploit_available
        datetime published_at
    }
    VULNERABILITY {
        int id PK
        int asset_id FK
        int cve_id FK
        int scan_id FK
        enum status
        int risk_score
        enum risk_level
        datetime detected_at
        datetime fixed_at
    }
    REMEDIATION_TASK {
        int id PK
        int vulnerability_id FK
        int assignee_id FK
        enum status
        enum priority
        datetime due_date
        datetime completed_at
    }
    REPORT {
        int id PK
        string title
        enum type
        json parameters
        json data
        int generated_by_id FK
        datetime created_at
    }
```

Исходный Mermaid-файл для создания `erd.png` хранится рядом в `erd.mmd`.
