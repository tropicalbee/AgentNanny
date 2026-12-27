import { useLayoutEffect } from "react"

// Remembers where the reader was on each page, for as long as the tab is open. Coming back, by the back button or by a link,
// lands on the same spot. A link to a chapter, such as docs.html#faq, goes to that chapter.
export function useKeepPlace() {
  useLayoutEffect(() => {
    const key = "place:" + location.pathname.replace("landing.html", "") // online, the landing page is also the home page
    const page = document.documentElement
    history.scrollRestoration = "manual"

    const [visit] = performance.getEntriesByType("navigation") as PerformanceNavigationTiming[]
    // The page is drawn by script, so the browser could not follow the address itself.
    const chapter = visit?.type === "navigate" && document.getElementById(location.hash.slice(1))
    let saved: string | null = null
    try { saved = sessionStorage.getItem(key) } catch { /* storage may be blocked */ }
    if (chapter) chapter.scrollIntoView()
    else if (saved) scrollTo(0, Number(saved) * page.scrollHeight)

    // Kept as a share of the page, so it still fits after the window changed size.
    const save = () => { try { sessionStorage.setItem(key, String(scrollY / page.scrollHeight)) } catch { /* as above */ } }
    addEventListener("pagehide", save)
    return () => removeEventListener("pagehide", save)
  }, [])
}
