import { cn } from "@/lib/utils"

// Brick, the AgentWall mascot: a wall of ink whose eyes are two bricks and whose
// stopped brick is the same red that marks blocked catches across the dashboard.

export function AgentWallMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className={cn("size-8 shrink-0", className)}>
      <rect width="32" height="32" rx="8" className="fill-foreground" />
      <g className="fill-background">
        <rect x="6" y="6.5" width="9.5" height="4.5" rx="1.4" />
        <rect x="16.5" y="6.5" width="9.5" height="4.5" rx="1.4" />
        <path d="M8.5 13.2 L14 14.6 L14 18.4 A2.75 2.75 0 0 1 8.5 18.4 Z" />
        <path d="M18 14.6 L23.5 13.2 L23.5 18.4 A2.75 2.75 0 0 1 18 18.4 Z" />
        <rect x="6" y="22.5" width="5" height="4.5" rx="1.4" />
        <rect x="21" y="22.5" width="5" height="4.5" rx="1.4" />
      </g>
      <rect x="12" y="22.5" width="8" height="4.5" rx="1.4" className="fill-critical" />
    </svg>
  )
}

export function AgentWallWordmark({ className }: { className?: string }) {
  return (
    <span className={cn("flex items-center gap-2.5", className)}>
      <AgentWallMark />
      <span className="flex flex-col leading-none">
        <span className="text-[15px] font-semibold tracking-[-0.01em]">AgentWall</span>
        <span className="mt-1 text-[11px] text-muted-foreground">MCP runtime firewall</span>
      </span>
    </span>
  )
}

// The full character, raising a fist against a threat. Used on empty states and the Try page.
export function BrickMascot({ className, title }: { className?: string; title?: string }) {
  return (
    <svg
      viewBox="0 0 240 200"
      role={title ? "img" : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      className={cn("h-auto w-48", className)}
    >
      <rect x="54" y="98" width="18" height="34" rx="9" className="fill-foreground" />
      <path d="M160 104 L186 72" strokeWidth="14" strokeLinecap="round" className="stroke-foreground" />
      <rect x="176" y="40" width="24" height="32" rx="10" className="fill-foreground" />
      <rect x="68" y="44" width="96" height="116" rx="22" className="fill-foreground" />
      <g className="fill-background">
        <rect x="80" y="56" width="34" height="14" rx="5" />
        <rect x="118" y="56" width="34" height="14" rx="5" />
        <path d="M90 88 L106 93 L106 106 A8 8 0 0 1 90 106 Z" />
        <path d="M126 93 L142 88 L142 106 A8 8 0 0 1 126 106 Z" />
        <rect x="80" y="130" width="16" height="14" rx="5" />
        <rect x="100" y="130" width="32" height="14" rx="5" />
        <rect x="136" y="130" width="16" height="14" rx="5" />
      </g>
      <rect x="84" y="156" width="16" height="22" rx="8" className="fill-foreground" />
      <rect x="132" y="156" width="16" height="22" rx="8" className="fill-foreground" />
      <path d="M224 30 L236 46 L224 62 L212 46 Z" className="fill-critical" />
      <path
        d="M206 34 L210 40 M206 58 L210 52 M204 46 H210"
        strokeWidth="4"
        strokeLinecap="round"
        className="stroke-critical"
      />
    </svg>
  )
}
