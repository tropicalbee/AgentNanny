import { useCallback, useEffect, useState } from "react"

export class ApiError extends Error {
  constructor(readonly status: number) {
    super("Dashboard request failed (" + status + ").")
  }
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch("/api" + path, options)
  if (!response.ok) throw new ApiError(response.status)
  return response.json() as Promise<T>
}

export function post<T = { ok: true }>(path: string, body: unknown) {
  const token = document.querySelector<HTMLMetaElement>('meta[name="agentnanny-token"]')?.content
  return request<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-AgentNanny-Token": token ?? "" },
    body: JSON.stringify(body),
  })
}

// Keeps the last answer on screen while the next one loads.
export function useKept<T>(value: T | undefined) {
  const [kept, setKept] = useState(value)
  if (value !== undefined && value !== kept) setKept(value)
  return value ?? kept
}

export function usePoll<T>(path: string | null) {
  const [revision, setRevision] = useState(0)
  const [result, setResult] = useState<{ path: string; data?: T; error?: Error }>()
  const refresh = useCallback(() => setRevision((value) => value + 1), [])

  useEffect(() => {
    if (path === null) return
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>

    async function poll(url: string) {
      try {
        const data = await request<T>(url, { signal: controller.signal })
        if (!controller.signal.aborted) setResult({ path: url, data })
      } catch (error) {
        if (!controller.signal.aborted && error instanceof Error) {
          setResult((prior) => ({ path: url, data: prior?.path === url ? prior.data : undefined, error }))
        }
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(() => void poll(url), 2000)
      }
    }

    void poll(path)
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [path, revision])

  const current = result?.path === path ? result : undefined
  return { data: current?.data, error: current?.error, refresh }
}
