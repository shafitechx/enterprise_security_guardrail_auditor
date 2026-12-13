# GuardRail — developer commands. Servers bind to 127.0.0.1 by default.
PYTHON      ?= python3.12
VENV        ?= .venv
BIN         := $(VENV)/bin
API_HOST    ?= 127.0.0.1
API_PORT    ?= 8000
# DASHBOARD_HOST / DASHBOARD_PORT (the names in .env.example) are accepted as aliases of DASH_HOST / DASH_PORT.
# Precedence: DASH_* on the command line or in the environment, then DASHBOARD_*, then the localhost default.
ifdef DASHBOARD_HOST
DASH_HOST   ?= $(DASHBOARD_HOST)
endif
ifdef DASHBOARD_PORT
DASH_PORT   ?= $(DASHBOARD_PORT)
endif
DASH_HOST   ?= 127.0.0.1
DASH_PORT   ?= 8501

.PHONY: install api dashboard run test

install:
	$(PYTHON) -m venv $(VENV)
	$(BIN)/pip install --upgrade pip
	$(BIN)/pip install -r requirements.txt

api:
	$(BIN)/uvicorn app.main:app --host $(API_HOST) --port $(API_PORT)

dashboard:
	$(BIN)/streamlit run dashboard/app.py --server.address $(DASH_HOST) --server.port $(DASH_PORT) --server.headless true --browser.gatherUsageStats false

# Both servers in one terminal (Ctrl+C stops both). Same localhost binding as `make api` and `make dashboard`.
run:
	$(MAKE) -j2 api dashboard

test:
	$(BIN)/python -m pytest
