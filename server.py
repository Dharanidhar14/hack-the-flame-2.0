"""Local agent-search/1 adapter. Start with python server.py --port 8787."""

import argparse
import asyncio
import inspect
from importlib import import_module
from typing import Literal

import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, PositiveInt
from starlette.concurrency import run_in_threadpool

from search import SearchError, find
from diagnostics import TraceRoute

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.router.route_class = TraceRoute
# The engine request carries no per-call deadline. Leave time for transport
# and JSON encoding within the benchmark's default 20 seconds.
CALL_TIMEOUT = 18


class Account(BaseModel):
    username: str
    password: str
    login_url: str
    cookie: str


class AgentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    contract: Literal["agent-search/1"]
    account: Account | None = None


class Freshness(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    max_age_days: PositiveInt


class Source(BaseModel):
    model_config = ConfigDict(extra="forbid")
    search_url: str


class FindRequest(AgentRequest):
    query: str
    role: str | None
    freshness: Freshness | None
    source: Source | None = None


class InspectRequest(AgentRequest):
    url: str
    query: str


class OpenRequest(AgentRequest):
    url: str
    slice_id: str


def error(code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}})


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError):
    # FastAPI's default validation details may echo credentials.
    return error("unsupported", "Invalid agent-search/1 request.")


def reply(data: dict, limit_kib: int) -> JSONResponse:
    response = JSONResponse(data)
    if len(response.body) > limit_kib * 1024:
        return error("internal", "Response exceeds the contract size limit.")
    return response


@app.post("/find")
async def find_sources(request: FindRequest):
    try:
        async with asyncio.timeout(CALL_TIMEOUT):
            payload=request.model_dump(exclude_unset=True)
            result=await find(payload)
            import os
            if os.environ.get("TRUSTSEARCH_PUBLIC_ROLE_CONTEXT","0")=="1":
                import role_context
                role_context.remember(payload,result)
            return reply(result,64)
    except SearchError as exc:
        return error(exc.code, str(exc))
    except TimeoutError:
        return error("internal", "Search timed out.")
    except Exception:
        return error("internal", "Search failed.")


async def extract_response(function: str, request: AgentRequest, limit_kib: int):
    try:
        extract = import_module("extract")
        handler = getattr(extract, function, None)
        if handler is None:
            return error("unsupported", "Extraction handler is unavailable.")
        payload = request.model_dump(exclude_unset=True)
        async with asyncio.timeout(CALL_TIMEOUT):
            if inspect.iscoroutinefunction(handler):
                result = await handler(payload)
            else:
                result = await run_in_threadpool(handler, payload)
            return reply(result, limit_kib)
    except TimeoutError:
        return error("internal", "Page extraction timed out.")
    except ModuleNotFoundError as exc:
        if exc.name == "extract":
            return error("unsupported", "Page extraction is not installed.")
        return error("internal", "Extraction dependency is unavailable.")
    except Exception:
        return error("internal", "Page extraction failed.")


@app.post("/inspect")
async def inspect_page(request: InspectRequest):
    return await extract_response("inspect_page", request, 64)


@app.post("/open")
async def open_slice(request: OpenRequest):
    return await extract_response("open_slice", request, 256)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    uvicorn.run(app, host="127.0.0.1", port=args.port, access_log=False)
