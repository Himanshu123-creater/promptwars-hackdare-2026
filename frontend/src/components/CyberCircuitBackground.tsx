export function CyberCircuitBackground() {
  return (
    <div className="cyber-circuit-bg" aria-hidden="true">
      <div className="cyber-ambient-glow" />
      <div className="cyber-perspective-grid" />
      <div className="cyber-scanlines" />

      <svg
        className="cyber-circuit-svg"
        viewBox="0 0 1600 900"
        preserveAspectRatio="xMidYMid slice"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        <defs>
          <filter id="crimson-glow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Base dark cherry-red circuit traces (depth layer) */}
        <g stroke="#4a0e1b" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
          <path d="M0 110 H240 L290 160 H540 L590 110 H860 L920 170 H1320 L1380 110 H1600" />
          <path d="M0 280 H180 L230 230 H470 L530 290 H780 L830 240 H1150 L1210 300 H1600" />
          <path d="M0 470 H290 L350 530 H650 L700 480 H980 L1040 540 H1360 L1420 480 H1600" />
          <path d="M0 660 H210 L260 610 H560 L620 670 H910 L960 620 H1260 L1310 670 H1600" />
          <path d="M0 810 H340 L400 750 H740 L790 810 H1120 L1180 750 H1600" />
          <path d="M240 0 V110 M540 160 V290 M860 0 V110 M1150 240 V480 M650 530 V670 M1040 540 V750 M350 530 V810" />
        </g>

        {/* Glowing crimson electronic pathways with animated traveling light pulses */}
        <g filter="url(#crimson-glow)" strokeLinecap="round" strokeLinejoin="round">
          <path
            className="circuit-pulse circuit-pulse-a"
            d="M0 110 H240 L290 160 H540 L590 110 H860 L920 170 H1320 L1380 110 H1600"
            stroke="#ff2a4d"
            strokeWidth="2"
          />
          <path
            className="circuit-pulse circuit-pulse-b"
            d="M1600 280 H1210 L1150 240 H830 L780 290 H530 L470 230 H230 L180 280 H0"
            stroke="#e11d48"
            strokeWidth="2"
          />
          <path
            className="circuit-pulse circuit-pulse-c"
            d="M0 470 H290 L350 530 H650 L700 480 H980 L1040 540 H1360 L1420 480 H1600"
            stroke="#ff3b5c"
            strokeWidth="2"
          />
          <path
            className="circuit-pulse circuit-pulse-d"
            d="M1600 670 H1310 L1260 620 H960 L910 670 H620 L560 610 H260 L210 660 H0"
            stroke="#ff1e42"
            strokeWidth="2"
          />
          <path
            className="circuit-pulse circuit-pulse-e"
            d="M240 0 V110 L290 160 H540 V290 L780 290 H1150 V480"
            stroke="#fb7185"
            strokeWidth="1.6"
          />
        </g>

        {/* Connected circuit nodes with pulsing crimson cores */}
        <g filter="url(#crimson-glow)">
          {[
            [240, 110],
            [540, 160],
            [860, 110],
            [1320, 170],
            [230, 230],
            [780, 290],
            [1150, 240],
            [350, 530],
            [650, 530],
            [1040, 540],
            [1420, 480],
            [260, 610],
            [620, 670],
            [960, 620],
            [1310, 670],
            [400, 750],
            [1180, 750],
          ].map(([cx, cy], idx) => (
            <g key={idx}>
              <circle cx={cx} cy={cy} r="6" fill="#2a0710" stroke="#7f1d2e" strokeWidth="1.5" />
              <circle
                className="circuit-node-core"
                cx={cx}
                cy={cy}
                r="2.8"
                fill="#ff3b5c"
                style={{ animationDelay: `${(idx % 5) * 0.45}s` }}
              />
            </g>
          ))}
        </g>
      </svg>
    </div>
  );
}
