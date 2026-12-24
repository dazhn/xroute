/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Minimal zero-dependency ISO/IEC 18004 QR Code (Byte mode, EC Level L, V1-V20) SVG generator
 */

'use strict';
'require baseclass';

/* GF(256) exp/log tables with primitive polynomial 0x11d */
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
	let x = 1;
	for (let i = 0; i < 255; i++) {
		GF_EXP[i] = x;
		GF_LOG[x] = i;
		x <<= 1;
		if (x & 0x100)
			x ^= 0x11d;
	}
	for (let i = 255; i < 512; i++)
		GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
	return (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsPoly(ecLen) {
	let p = [1];
	for (let i = 0; i < ecLen; i++) {
		let next = new Array(p.length + 1).fill(0);
		let factor = GF_EXP[i];
		for (let j = 0; j < p.length; j++) {
			next[j] ^= p[j];
			next[j + 1] ^= gfMul(p[j], factor);
		}
		p = next;
	}
	return p;
}

function rsRemainder(data, ecLen) {
	let gen = rsPoly(ecLen);
	let rem = new Uint8Array(ecLen);
	for (let i = 0; i < data.length; i++) {
		let factor = data[i] ^ rem[0];
		for (let j = 0; j < ecLen - 1; j++)
			rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
		rem[ecLen - 1] = gfMul(gen[ecLen], factor);
	}
	return rem;
}

/* [totalCodewords, ecPerBlock, g1Blocks, g1DataCw, g2Blocks, g2DataCw] for EC Level L, V1..V20 */
const VER_L = [
	null,
	[26,   7,  1, 19, 0,  0],  /* V1  */
	[44,  10,  1, 34, 0,  0],  /* V2  */
	[70,  15,  1, 55, 0,  0],  /* V3  */
	[100, 20,  1, 80, 0,  0],  /* V4  */
	[134, 26,  1, 108, 0, 0],  /* V5  */
	[172, 18,  2, 68, 0,  0],  /* V6  */
	[196, 20,  2, 78, 0,  0],  /* V7  */
	[242, 24,  2, 97, 0,  0],  /* V8  */
	[292, 30,  2, 116, 0, 0],  /* V9  */
	[346, 18,  2, 68, 2, 69],  /* V10 */
	[404, 20,  4, 81, 0,  0],  /* V11 */
	[466, 24,  2, 92, 2, 93],  /* V12 */
	[532, 26,  4, 107, 0, 0],  /* V13 */
	[581, 30,  3, 115, 1, 116],/* V14 */
	[655, 22,  5, 87, 1, 88],  /* V15 */
	[733, 24,  5, 98, 1, 99],  /* V16 */
	[815, 28,  1, 107, 5, 108],/* V17 */
	[901, 30,  5, 120, 1, 121],/* V18 */
	[991, 28,  3, 113, 4, 114],/* V19 */
	[1085, 28, 3, 107, 5, 108] /* V20 */
];

const ALIGN_POS = [
	null,
	[],
	[6, 18],
	[6, 22],
	[6, 26],
	[6, 30],
	[6, 34],
	[6, 22, 38],
	[6, 24, 42],
	[6, 26, 46],
	[6, 28, 50],
	[6, 30, 54],
	[6, 32, 58],
	[6, 34, 62],
	[6, 26, 46, 66],
	[6, 26, 48, 70],
	[6, 26, 50, 74],
	[6, 30, 54, 78],
	[6, 30, 56, 82],
	[6, 30, 58, 86],
	[6, 34, 62, 90]
];

function toUtf8Bytes(str) {
	if (typeof TextEncoder !== 'undefined')
		return Array.from(new TextEncoder().encode(str));
	let out = [];
	for (let i = 0; i < str.length; i++) {
		let c = str.charCodeAt(i);
		if (c < 0x80) {
			out.push(c);
		} else if (c < 0x800) {
			out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
		} else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
			let c2 = str.charCodeAt(++i);
			let cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
			out.push(
				0xf0 | (cp >> 18),
				0x80 | ((cp >> 12) & 0x3f),
				0x80 | ((cp >> 6) & 0x3f),
				0x80 | (cp & 0x3f)
			);
		} else {
			out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
		}
	}
	return out;
}

function bchFormat(ecBits, mask) {
	let data = (ecBits << 3) | mask;
	let rem = data << 10;
	for (let i = 14; i >= 10; i--) {
		if (rem & (1 << i))
			rem ^= 0x537 << (i - 10);
	}
	return ((data << 10) | rem) ^ 0x5412;
}

function bchVersion(ver) {
	let rem = ver << 12;
	for (let i = 17; i >= 12; i--) {
		if (rem & (1 << i))
			rem ^= 0x1f25 << (i - 12);
	}
	return (ver << 12) | rem;
}

function encodeQrMatrix(text) {
	let bytes = toUtf8Bytes(String(text || ''));
	let ver = 0;
	for (let v = 1; v <= 20; v++) {
		let info = VER_L[v];
		let dataCap = info[2] * info[3] + info[4] * info[5];
		let headerBits = 4 + (v < 10 ? 8 : 16);
		if (headerBits + bytes.length * 8 <= dataCap * 8) {
			ver = v;
			break;
		}
	}
	if (!ver)
		return null;

	let info = VER_L[ver];
	let ecLen = info[1], g1 = info[2], d1 = info[3], g2 = info[4], d2 = info[5];
	let dataCap = g1 * d1 + g2 * d2;

	/* Bit buffer: mode 0100 (byte), length, payload, terminator, pad */
	let bits = [];
	let pushBits = (val, len) => {
		for (let i = len - 1; i >= 0; i--)
			bits.push((val >>> i) & 1);
	};
	pushBits(0x4, 4);
	pushBits(bytes.length, ver < 10 ? 8 : 16);
	for (let b of bytes)
		pushBits(b, 8);
	for (let i = 0; i < 4 && bits.length < dataCap * 8; i++)
		bits.push(0);
	while (bits.length % 8 !== 0)
		bits.push(0);

	let dataCw = [];
	for (let i = 0; i < bits.length; i += 8) {
		let v = 0;
		for (let j = 0; j < 8; j++)
			v = (v << 1) | bits[i + j];
		dataCw.push(v);
	}
	let padToggle = 0;
	while (dataCw.length < dataCap) {
		dataCw.push(padToggle ? 0x11 : 0xec);
		padToggle ^= 1;
	}

	/* Split into RS blocks and interleave */
	let blocks = [];
	let ecs = [];
	let off = 0;
	for (let i = 0; i < g1; i++) {
		let blk = dataCw.slice(off, off + d1);
		off += d1;
		blocks.push(blk);
		ecs.push(rsRemainder(blk, ecLen));
	}
	for (let i = 0; i < g2; i++) {
		let blk = dataCw.slice(off, off + d2);
		off += d2;
		blocks.push(blk);
		ecs.push(rsRemainder(blk, ecLen));
	}

	let maxD = Math.max(d1, d2);
	let finalBits = [];
	for (let i = 0; i < maxD; i++) {
		for (let blk of blocks) {
			if (i < blk.length) {
				for (let b = 7; b >= 0; b--)
					finalBits.push((blk[i] >>> b) & 1);
			}
		}
	}
	for (let i = 0; i < ecLen; i++) {
		for (let ec of ecs) {
			for (let b = 7; b >= 0; b--)
				finalBits.push((ec[i] >>> b) & 1);
		}
	}

	/* Build function patterns */
	let size = ver * 4 + 17;
	let mod = Array.from({ length: size }, () => new Uint8Array(size));
	let isFunc = Array.from({ length: size }, () => new Uint8Array(size));

	let setFunc = (r, c, dark) => {
		if (r >= 0 && r < size && c >= 0 && c < size) {
			mod[r][c] = dark ? 1 : 0;
			isFunc[r][c] = 1;
		}
	};

	let drawFinder = (r0, c0) => {
		for (let dr = -1; dr <= 7; dr++) {
			for (let dc = -1; dc <= 7; dc++) {
				let r = r0 + dr, c = c0 + dc;
				let dark = (dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6) &&
					(dr === 0 || dr === 6 || dc === 0 || dc === 6 ||
					(dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
				setFunc(r, c, dark);
			}
		}
	};
	drawFinder(0, 0);
	drawFinder(0, size - 7);
	drawFinder(size - 7, 0);

	/* Timing patterns */
	for (let i = 8; i < size - 8; i++) {
		setFunc(6, i, (i % 2) === 0);
		setFunc(i, 6, (i % 2) === 0);
	}

	/* Alignment patterns */
	let ap = ALIGN_POS[ver];
	for (let r0 of ap) {
		for (let c0 of ap) {
			if ((r0 === 6 && c0 === 6) || (r0 === 6 && c0 === size - 7) || (r0 === size - 7 && c0 === 6))
				continue;
			for (let dr = -2; dr <= 2; dr++) {
				for (let dc = -2; dc <= 2; dc++) {
					let dist = Math.max(Math.abs(dr), Math.abs(dc));
					setFunc(r0 + dr, c0 + dc, dist !== 1);
				}
			}
		}
	}

	/* Reserve format info + dark module */
	for (let i = 0; i <= 8; i++) {
		if (i !== 6) {
			setFunc(8, i, false);
			setFunc(i, 8, false);
		}
	}
	for (let i = size - 8; i < size; i++) {
		setFunc(8, i, false);
		setFunc(i, 8, false);
	}
	setFunc(size - 8, 8, true);

	/* Version info for V7+ */
	if (ver >= 7) {
		let vbits = bchVersion(ver);
		for (let i = 0; i < 18; i++) {
			let bit = ((vbits >>> i) & 1) === 1;
			let a = Math.floor(i / 3), b = size - 11 + (i % 3);
			setFunc(a, b, bit);
			setFunc(b, a, bit);
		}
	}

	/* Place data bits in zigzag */
	let bitIdx = 0;
	let dirUp = true;
	for (let right = size - 1; right >= 1; right -= 2) {
		if (right === 6)
			right = 5;
		for (let step = 0; step < size; step++) {
			let r = dirUp ? (size - 1 - step) : step;
			for (let dx = 0; dx < 2; dx++) {
				let c = right - dx;
				if (!isFunc[r][c]) {
					mod[r][c] = (bitIdx < finalBits.length) ? finalBits[bitIdx++] : 0;
				}
			}
		}
		dirUp = !dirUp;
	}

	/* Try all 8 masks and pick lowest penalty */
	let maskFn = (m, r, c) => {
		switch (m) {
		case 0: return ((r + c) % 2) === 0;
		case 1: return (r % 2) === 0;
		case 2: return (c % 3) === 0;
		case 3: return ((r + c) % 3) === 0;
		case 4: return ((Math.floor(r / 2) + Math.floor(c / 3)) % 2) === 0;
		case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
		case 6: return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
		case 7: return (((r + c) % 2 + (r * c) % 3) % 2) === 0;
		}
		return false;
	};

	let writeFormat = (grid, m) => {
		let fbits = bchFormat(0x1, m); /* EC Level L = 01; bit 14 = MSB, bit 0 = LSB */
		let bit = (k) => (fbits >>> k) & 1;
		/* Copy 1: around top-left finder (bit 14 at (8,0) -> bit 0 at (0,8)) */
		for (let i = 0; i <= 5; i++)
			grid[8][i] = bit(14 - i);
		grid[8][7] = bit(8);
		grid[8][8] = bit(7);
		grid[7][8] = bit(6);
		for (let i = 0; i <= 5; i++)
			grid[5 - i][8] = bit(5 - i);
		/* Copy 2: bottom-left vertical (bit 14..8) & top-right horizontal (bit 7..0) */
		for (let i = 0; i <= 6; i++)
			grid[size - 1 - i][8] = bit(14 - i);
		for (let i = 0; i <= 7; i++)
			grid[8][size - 8 + i] = bit(7 - i);
		grid[size - 8][8] = 1;
	};

	let penalty = (grid) => {
		let p = 0;
		/* Rule 1: runs of 5+ */
		for (let r = 0; r < size; r++) {
			let run = 1;
			for (let c = 1; c < size; c++) {
				if (grid[r][c] === grid[r][c - 1]) {
					run++;
					if (run === 5) p += 3;
					else if (run > 5) p += 1;
				} else run = 1;
			}
		}
		for (let c = 0; c < size; c++) {
			let run = 1;
			for (let r = 1; r < size; r++) {
				if (grid[r][c] === grid[r - 1][c]) {
					run++;
					if (run === 5) p += 3;
					else if (run > 5) p += 1;
				} else run = 1;
			}
		}
		/* Rule 2: 2x2 blocks */
		for (let r = 0; r < size - 1; r++) {
			for (let c = 0; c < size - 1; c++) {
				let v = grid[r][c];
				if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1])
					p += 3;
			}
		}
		/* Rule 4: dark ratio */
		let dark = 0;
		for (let r = 0; r < size; r++)
			for (let c = 0; c < size; c++)
				dark += grid[r][c];
		let pct = Math.abs(dark * 100 / (size * size) - 50);
		p += Math.floor(pct / 5) * 10;
		return p;
	};

	let bestGrid = null, bestScore = Infinity;
	for (let m = 0; m < 8; m++) {
		let g = mod.map((row, r) => {
			let copy = new Uint8Array(row);
			for (let c = 0; c < size; c++) {
				if (!isFunc[r][c] && maskFn(m, r, c))
					copy[c] ^= 1;
			}
			return copy;
		});
		writeFormat(g, m);
		let sc = penalty(g);
		if (sc < bestScore) {
			bestScore = sc;
			bestGrid = g;
		}
	}

	return bestGrid;
}

function renderSvg(text, pxSize) {
	let grid = encodeQrMatrix(text);
	if (!grid)
		return null;
	let n = grid.length;
	let quiet = 4;
	let total = n + quiet * 2;
	let d = [];
	for (let r = 0; r < n; r++) {
		let c = 0;
		while (c < n) {
			if (grid[r][c]) {
				let start = c;
				while (c < n && grid[r][c])
					c++;
				d.push(`M${start + quiet},${r + quiet}h${c - start}v1h-${c - start}z`);
			} else {
				c++;
			}
		}
	}
	let sz = pxSize || 220;
	return `<svg xmlns="http://www.w3.org/2000/svg" width="${sz}" height="${sz}" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges">` +
		`<rect width="${total}" height="${total}" fill="#ffffff"/>` +
		`<path d="${d.join('')}" fill="#000000"/></svg>`;
}

return baseclass.extend({
	encodeMatrix: encodeQrMatrix,
	renderSvg: renderSvg
});
