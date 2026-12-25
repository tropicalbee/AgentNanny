import { cn } from "@/lib/utils"

// Brick, the AgentNanny mascot: a small wall with round eyes that swats away a red, spiky threat.
// Colours come from theme tokens, so Brick inverts cleanly in the dark appearance.

export function AgentNannyMark({ className }: { className?: string }) {
  return (
    <svg viewBox="8 6 48 54" aria-hidden="true" className={cn("size-8 shrink-0", className)}>
      <rect x="10" y="8" width="44" height="50" rx="9" className="fill-foreground" />
      <g className="fill-background">
        <rect x="16" y="14" width="15" height="6" rx="2" />
        <rect x="33" y="14" width="15" height="6" rx="2" />
        <ellipse cx="25" cy="34" rx="5" ry="6" />
        <ellipse cx="39" cy="34" rx="5" ry="6" />
      </g>
      <g className="fill-foreground">
        <circle cx="26.5" cy="33" r="2.3" />
        <circle cx="40.5" cy="33" r="2.3" />
      </g>
      <path d="M25 45.5 q7 6.5 14 0" strokeWidth="4" strokeLinecap="round" fill="none" className="stroke-critical" />
    </svg>
  )
}

export function AgentNannyWordmark({ className }: { className?: string }) {
  return (
    <span className={cn("flex items-center gap-2", className)}>
      <AgentNannyMark className="size-7" />
      <span className="flex flex-col leading-none">
        <span className="text-[15px] font-semibold tracking-[-0.01em]">AgentNanny</span>
        <span className="wordmark-tagline mt-1 text-xs text-muted-foreground">MCP runtime firewall</span>
      </span>
    </span>
  )
}

// The full character, used on empty states.
export function BrickMascot({ className, title }: { className?: string; title?: string }) {
  return (
    <svg
      viewBox="30 28 196 162"
      role={title ? "img" : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      className={cn("h-auto w-48", className)}
    >
      <g strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" className="stroke-foreground">
        <path d="M146 110 C162 104 170 92 172 80" fill="none" />
        <path d="M166 78 l6 -10 m-6 10 l12 -4 m-12 4 l10 4" fill="none" />
        <rect x="62" y="56" width="88" height="104" rx="16" className="fill-foreground" />
        <path d="M84 168 v14 M128 168 v14" />
        <path d="M60 116 C46 122 40 132 40 142" fill="none" />
      </g>
      <g className="fill-background">
        <rect x="72" y="66" width="32" height="12" rx="3" />
        <rect x="108" y="66" width="32" height="12" rx="3" />
        <rect x="72" y="134" width="20" height="12" rx="3" />
        <rect x="96" y="134" width="44" height="12" rx="3" />
        <ellipse cx="91" cy="102" rx="10" ry="12" />
        <ellipse cx="121" cy="102" rx="10" ry="12" />
      </g>
      <g className="fill-foreground">
        <circle cx="95" cy="100" r="4.5" />
        <circle cx="125" cy="100" r="4.5" />
      </g>
      <path d="M95 120 q11 9 22 0" strokeWidth="3.5" fill="none" strokeLinecap="round" className="stroke-background" />
      <g transform="translate(196 74)">
        <path
          d="M0 -20 L5 -9 L17 -12 L11 -1 L20 7 L8 9 L7 21 L-2 13 L-12 19 L-11 7 L-21 1 L-10 -5 L-13 -17 L-3 -11 Z"
          className="fill-critical"
        />
        <circle cx="-5" cy="0" r="2.6" className="fill-background" />
        <circle cx="5" cy="0" r="2.6" className="fill-background" />
      </g>
      <path
        d="M182 50 l8 -6 M196 44 l3 -9 M210 52 l8 -4"
        strokeWidth="3"
        strokeLinecap="round"
        className="stroke-critical"
      />
    </svg>
  )
}
