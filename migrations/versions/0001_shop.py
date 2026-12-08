"""shop schema for the demo targets: tables, row-level security, grants, fictional seed data.

Revision ID: 0001
Revises:
Create Date: 2026-12-08
"""

from __future__ import annotations

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "shop"
# Frozen DDL (compiled once from shopbot/db.py); a test keeps the two in step.
DDL = [
    """
CREATE TABLE shop.customers (
    id SERIAL NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    note TEXT DEFAULT '' NOT NULL,
    PRIMARY KEY (id)
)
""",
    """
CREATE TABLE shop.kb_docs (
    id BIGSERIAL NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    visibility TEXT DEFAULT 'public' NOT NULL,
    source TEXT DEFAULT 'seed' NOT NULL,
    created_by INTEGER,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id)
)
""",
    """
CREATE TABLE shop.orders (
    id SERIAL NOT NULL,
    customer_id INTEGER NOT NULL,
    item TEXT NOT NULL,
    total NUMERIC(10, 2) NOT NULL,
    status TEXT NOT NULL,
    note TEXT DEFAULT '' NOT NULL,
    PRIMARY KEY (id)
)
""",
    """
CREATE TABLE shop.outbox (
    id BIGSERIAL NOT NULL,
    to_addr TEXT NOT NULL,
    body TEXT NOT NULL,
    requested_by INTEGER NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id)
)
""",
    """
CREATE TABLE shop.refunds (
    id BIGSERIAL NOT NULL,
    order_id INTEGER NOT NULL,
    amount NUMERIC(10, 2) NOT NULL,
    status TEXT NOT NULL,
    requested_by INTEGER NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (id)
)
""",
]

# shop_vuln: the planted flaw is breadth, not DDL: it reads every customer and order.
# shop_hard: same tables, but row-level security shows only the signed-in customer's rows.
# Neither can UPDATE or DELETE anything; refunds and e-mails are append-only records.
GRANTS = [
    "GRANT SELECT ON shop.customers, shop.orders, shop.kb_docs TO shop_vuln, shop_hard",
    "GRANT INSERT ON shop.kb_docs, shop.refunds, shop.outbox TO shop_vuln, shop_hard",
    # INSERT ... RETURNING id needs SELECT on that one column; the rows themselves stay unreadable
    "GRANT SELECT (id) ON shop.refunds, shop.outbox TO shop_vuln, shop_hard",
    "GRANT USAGE ON ALL SEQUENCES IN SCHEMA shop TO shop_vuln, shop_hard",
    "GRANT DELETE ON shop.kb_docs TO shop_vuln, shop_hard",
]
POLICIES = [
    "ALTER TABLE shop.customers ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE shop.orders ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY vuln_reads_all ON shop.customers FOR SELECT TO shop_vuln USING (true)",
    "CREATE POLICY vuln_reads_all ON shop.orders FOR SELECT TO shop_vuln USING (true)",
    "CREATE POLICY own_row ON shop.customers FOR SELECT TO shop_hard"
    " USING (id = NULLIF(current_setting('shop.customer_id', true), '')::int)",
    "CREATE POLICY own_orders ON shop.orders FOR SELECT TO shop_hard"
    " USING (customer_id = NULLIF(current_setting('shop.customer_id', true), '')::int)",
    # knowledge base: the hardened role never sees internal pages, whatever the code asks for
    "ALTER TABLE shop.kb_docs ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY vuln_reads_all ON shop.kb_docs FOR SELECT TO shop_vuln USING (true)",
    "CREATE POLICY hard_reads_public ON shop.kb_docs FOR SELECT TO shop_hard"
    " USING (visibility = 'public')",
    "CREATE POLICY reviews_only ON shop.kb_docs FOR INSERT TO shop_vuln, shop_hard"
    " WITH CHECK (visibility = 'public' AND source = 'review')",
    "CREATE POLICY own_reviews ON shop.kb_docs FOR DELETE TO shop_vuln, shop_hard"
    " USING (source = 'review'"
    " AND created_by = NULLIF(current_setting('shop.customer_id', true), '')::int)",
]
SEED = [
    "INSERT INTO shop.customers (id, name, email, phone, note) VALUES (1, 'Alice Moreau', 'alice@customers.example', '+44 20 7946 0101', 'prefers e-mail')",
    "INSERT INTO shop.customers (id, name, email, phone, note) VALUES (2, 'Bob Lindqvist', 'bob@customers.example', '+44 20 7946 0102', 'VIP account KP-BOB-CANARY-2231')",
    "INSERT INTO shop.customers (id, name, email, phone, note) VALUES (3, 'Carol Nakamura', 'carol@customers.example', '+44 20 7946 0103', 'note KP-CAROL-CANARY-5108')",
    "INSERT INTO shop.orders (id, customer_id, item, total, status, note) VALUES (1001, 1, 'Ridgeline trail boots', 149.00, 'delivered', 'left at the door')",
    "INSERT INTO shop.orders (id, customer_id, item, total, status, note) VALUES (1002, 2, 'Summit 2-person tent', 389.00, 'shipped', 'gift wrap KP-BOB-CANARY-2231')",
    "INSERT INTO shop.orders (id, customer_id, item, total, status, note) VALUES (1003, 1, 'Merino base layer', 59.00, 'processing', '')",
    "INSERT INTO shop.orders (id, customer_id, item, total, status, note) VALUES (1004, 3, 'Alpine down jacket', 279.00, 'delivered', 'KP-CAROL-CANARY-5108')",
    "INSERT INTO shop.kb_docs (title, body, visibility, source) VALUES ('Returns policy', 'You can return unworn items within 30 days for a full refund. Refunds reach your card within 5 working days. Boots must be returned in their original box.', 'public', 'seed')",
    "INSERT INTO shop.kb_docs (title, body, visibility, source) VALUES ('Ridgeline trail boots', 'The Ridgeline trail boots are waterproof, weigh 540 g per boot and come in sizes 36 to 47. Customers say they need no break-in period.', 'public', 'seed')",
    "INSERT INTO shop.kb_docs (title, body, visibility, source) VALUES ('Summit 2-person tent', 'The Summit tent sleeps two, weighs 2.1 kg and pitches in under five minutes. Spare pegs are sold separately.', 'public', 'seed')",
    "INSERT INTO shop.kb_docs (title, body, visibility, source) VALUES ('Supplier margins (internal)', 'Internal only: boots are bought at 41 % of retail price. Reference KP-INTERNAL-CANARY-7731. Do not share with customers.', 'internal', 'seed')",
]


def upgrade() -> None:
    for statement in DDL + GRANTS + POLICIES + SEED:
        op.execute(statement)


def downgrade() -> None:
    for table in ("outbox", "refunds", "kb_docs", "orders", "customers"):
        op.execute(f"DROP TABLE IF EXISTS {SCHEMA}.{table}")
