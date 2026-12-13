# AEGISNEXUS
## Cloud Security Posture Management Platform

AEGISNEXUS is a cloud security platform prototype for cloud asset inventory, security posture assessment, risk prioritization and remediation governance.

### Features
- Cloud asset inventory
- Security findings and lifecycle management
- Risk scoring and prioritization
- Security posture analytics
- Attack surface and attack path analysis
- Compliance overview
- JWT authentication and password hashing
- Audit history and remediation approvals
- Remediation dry-run workflows
- Interactive security dashboard

### Technology Stack
- Python, FastAPI
- PostgreSQL, SQLAlchemy, Alembic
- React, TypeScript, Vite
- Recharts, Framer Motion
- Boto3, Pytest, JWT, Argon2

### Architecture
React Dashboard -> FastAPI -> Security Assessment Engine -> PostgreSQL

### Verification
- Backend: 93 tests passed
- Frontend lint: passed
- TypeScript compilation: passed
- Production build: passed

### Cloud Integration Status
AWS discovery and assessment currently use a MOCK provider. Live AWS account scanning has not yet been validated.

Remediation workflows support dry-runs and approval processes. Real cloud modifications are not claimed.

### Local Setup
1. Install Python 3.13, PostgreSQL, Node.js and npm.
2. Copy `.env.example` to `.env`.
3. Configure database URL and a strong JWT secret.
4. Install backend dependencies:
   `python -m pip install -r backend/requirements.txt`
5. Run migrations:
   `python -m alembic upgrade head`
6. Start backend:
   `python -m uvicorn app.main:app --app-dir backend --reload`
7. Start frontend from its folder:
   `npm install`
   `npm run dev`
