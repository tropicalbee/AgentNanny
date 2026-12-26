import { useId } from "react"

// An A that is a road running into the fog, with the barrier down across it. The road takes the text colour, and
// --logo-red sets the arm. Below 40 pixels use `plain`: the stripes would blur.
export function Logo({ size, plain = false }: { size: number; plain?: boolean }) {
  const arm = useId()
  return <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" style={{ flex: "none" }}>
    <path fill="currentColor" fillRule="evenodd" d="M27.3 6h9.4a3 3 0 0 1 2.8 1.9L45.84 28H18.16L24.5 7.9A3 3 0 0 1 27.3 6ZM31 12.5l-.8 9h3.6l-.8-9z" />
    <path fill="currentColor" d="M13.74 42h36.52l4.04 12.8a3 3 0 0 1-2.8 4.2H38L36 46h-8L26 59H12.5a3 3 0 0 1-2.8-4.2z" />
    {plain ? <rect x="6.5" y="31" width="51" height="8" rx="4" fill="var(--logo-red, #c5301c)" /> : <>
      <clipPath id={arm}><rect x="6.5" y="31" width="51" height="8" rx="4" /></clipPath>
      <g clipPath={`url(#${arm})`}>
        <path fill="#fcfdfd" d="M0 31h64v8H0z" />
        <path fill="var(--logo-red, #c5301c)" d="M-11.00 31H16.29L11.29 39H-16.00ZM23.57 31H30.86L25.86 39H18.57ZM38.14 31H45.43L40.43 39H33.14ZM52.71 31H80.00L75.00 39H47.71Z" />
      </g>
    </>}
  </svg>
}
