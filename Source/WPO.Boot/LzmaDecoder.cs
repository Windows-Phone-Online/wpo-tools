using System.Buffers.Binary;

namespace WPO.Boot;

internal static class LzmaDecoder
{
    public static Byte[] Decompress(ReadOnlySpan<Byte> input)
    {
        if (input.Length < 13) throw new InvalidDataException("Truncated LZMA stream header.");
        Byte prop = input[0];
        if (prop >= 9 * 5 * 5) throw new InvalidDataException("Invalid LZMA properties byte.");
        Int32 lc = prop % 9;
        Int32 rem = prop / 9;
        Int32 lp = rem % 5;
        Int32 pb = rem / 5;

        UInt32 dictSize = BinaryPrimitives.ReadUInt32LittleEndian(input[1..]);
        if (dictSize < 4096U) dictSize = 4096U;
        UInt64 outSize64 = BinaryPrimitives.ReadUInt64LittleEndian(input[5..]);
        if (outSize64 > 64UL * 1024 * 1024)
            throw new InvalidDataException("LZMA output size exceeds 64 MiB safety limit.");
        Int32 outSize = checked((Int32)outSize64);

        Byte[] output = new Byte[outSize];
        RangeCoder rc = new RangeCoder(input[13..]);

        Int32 numPosStates = 1 << pb;
        Int32 posStateMask = numPosStates - 1;
        Int32 numLitStates = 1 << (lc + lp);
        Int32 lpMask = (1 << lp) - 1;

        UInt16[] isMatch = InitProbs(12 * numPosStates);
        UInt16[] isRep = InitProbs(12);
        UInt16[] isRepG0 = InitProbs(12);
        UInt16[] isRepG1 = InitProbs(12);
        UInt16[] isRepG2 = InitProbs(12);
        UInt16[] isRep0Long = InitProbs(12 * numPosStates);
        UInt16[] posSlotDecoder = InitProbs(4 * 64);
        UInt16[] posDecoders = InitProbs(115);
        UInt16[] alignDecoder = InitProbs(16);
        UInt16[] literals = InitProbs(0x300 * numLitStates);
        LenDecoder lenDecoder = new LenDecoder(numPosStates);
        LenDecoder repLenDecoder = new LenDecoder(numPosStates);

        Int32 state = 0;
        UInt32 rep0 = 0U, rep1 = 0U, rep2 = 0U, rep3 = 0U;
        Int32 outPos = 0;
        Byte prevByte = 0;

        while (outPos < outSize)
        {
            Int32 posState = outPos & posStateMask;
            if (rc.DecodeBit(ref isMatch[(state << 4) + posState]) == 0)
            {
                Int32 litState = ((outPos & lpMask) << lc) + (prevByte >> (8 - lc));
                Int32 litBase = 0x300 * litState;
                Int32 symbol = 1;
                if (state >= 7)
                {
                    Byte matchByte = output[outPos - (Int32)rep0 - 1];
                    do
                    {
                        Int32 matchBit = (matchByte >> 7) & 1;
                        matchByte <<= 1;
                        Int32 bit = rc.DecodeBit(ref literals[litBase + ((1 + matchBit) << 8) + symbol]);
                        symbol = (symbol << 1) | bit;
                        if (matchBit != bit)
                        {
                            while (symbol < 0x100)
                                symbol = (symbol << 1) | rc.DecodeBit(ref literals[litBase + symbol]);
                            break;
                        }
                    }
                    while (symbol < 0x100);
                }
                else
                {
                    while (symbol < 0x100)
                        symbol = (symbol << 1) | rc.DecodeBit(ref literals[litBase + symbol]);
                }

                prevByte = (Byte)symbol;
                output[outPos++] = prevByte;
                state = state < 4 ? 0 : (state < 10 ? state - 3 : state - 6);
            }
            else
            {
                Int32 len;
                if (rc.DecodeBit(ref isRep[state]) == 1)
                {
                    if (rc.DecodeBit(ref isRepG0[state]) == 0)
                    {
                        if (rc.DecodeBit(ref isRep0Long[(state << 4) + posState]) == 0)
                        {
                            state = state < 7 ? 9 : 11;
                            prevByte = output[outPos - (Int32)rep0 - 1];
                            output[outPos++] = prevByte;
                            continue;
                        }
                    }
                    else
                    {
                        UInt32 dist;
                        if (rc.DecodeBit(ref isRepG1[state]) == 0)
                        {
                            dist = rep1;
                        }
                        else
                        {
                            if (rc.DecodeBit(ref isRepG2[state]) == 0) dist = rep2;
                            else { dist = rep3; rep3 = rep2; }
                            rep2 = rep1;
                        }
                        rep1 = rep0;
                        rep0 = dist;
                    }
                    len = repLenDecoder.Decode(ref rc, posState) + 2;
                    state = state < 7 ? 8 : 11;
                }
                else
                {
                    rep3 = rep2;
                    rep2 = rep1;
                    rep1 = rep0;
                    len = lenDecoder.Decode(ref rc, posState) + 2;
                    state = state < 7 ? 7 : 10;

                    Int32 lenToPosState = len - 2 < 4 ? len - 2 : 3;
                    Int32 posSlot = DecodeBitTree(ref rc, posSlotDecoder.AsSpan(lenToPosState * 64, 64), 6);
                    if (posSlot >= 4)
                    {
                        Int32 numDirectBits = (posSlot >> 1) - 1;
                        rep0 = (UInt32)((2 | (posSlot & 1)) << numDirectBits);
                        if (posSlot < 14)
                        {
                            rep0 += ReverseDecode(ref rc, posDecoders.AsSpan((Int32)rep0 - posSlot), numDirectBits);
                        }
                        else
                        {
                            rep0 += rc.DecodeDirectBits(numDirectBits - 4) << 4;
                            rep0 += ReverseDecode(ref rc, alignDecoder, 4);
                        }
                    }
                    else
                    {
                        rep0 = (UInt32)posSlot;
                    }
                }

                if (rep0 >= (UInt32)outPos || rep0 >= dictSize)
                    throw new InvalidDataException("LZMA match distance out of bounds.");

                for (Int32 i = 0; i < len && outPos < outSize; i++)
                {
                    prevByte = output[outPos - (Int32)rep0 - 1];
                    output[outPos++] = prevByte;
                }
            }
        }
        return output;
    }

    private static UInt16[] InitProbs(Int32 count)
    {
        UInt16[] probs = new UInt16[count];
        Array.Fill(probs, (UInt16)1024);
        return probs;
    }

    private static Int32 DecodeBitTree(ref RangeCoder rc, Span<UInt16> probs, Int32 numBits)
    {
        Int32 m = 1;
        for (Int32 i = 0; i < numBits; i++)
            m = (m << 1) | rc.DecodeBit(ref probs[m]);
        return m - (1 << numBits);
    }

    private static UInt32 ReverseDecode(ref RangeCoder rc, Span<UInt16> probs, Int32 numBits)
    {
        Int32 m = 1;
        UInt32 symbol = 0U;
        for (Int32 i = 0; i < numBits; i++)
        {
            Int32 bit = rc.DecodeBit(ref probs[m]);
            m = (m << 1) | bit;
            symbol |= (UInt32)(bit << i);
        }
        return symbol;
    }

    private sealed class LenDecoder
    {
        private UInt16 _choice = 1024;
        private UInt16 _choice2 = 1024;
        private readonly UInt16[] _low;
        private readonly UInt16[] _mid;
        private readonly UInt16[] _high = InitProbs(256);

        public LenDecoder(Int32 numPosStates)
        {
            _low = InitProbs(numPosStates * 8);
            _mid = InitProbs(numPosStates * 8);
        }

        public Int32 Decode(ref RangeCoder rc, Int32 posState)
        {
            if (rc.DecodeBit(ref _choice) == 0)
                return DecodeBitTree(ref rc, _low.AsSpan(posState * 8, 8), 3);
            if (rc.DecodeBit(ref _choice2) == 0)
                return 8 + DecodeBitTree(ref rc, _mid.AsSpan(posState * 8, 8), 3);
            return 16 + DecodeBitTree(ref rc, _high, 8);
        }
    }

    private ref struct RangeCoder
    {
        private readonly ReadOnlySpan<Byte> _src;
        private Int32 _pos;
        private UInt32 _range;
        private UInt32 _code;

        public RangeCoder(ReadOnlySpan<Byte> src)
        {
            _src = src;
            _pos = 0;
            _range = 0xFFFFFFFFU;
            _code = 0U;
            for (Int32 i = 0; i < 5; i++)
                _code = (_code << 8) | ReadByte();
        }

        private Byte ReadByte() => _pos < _src.Length ? _src[_pos++] : (Byte)0;

        public Int32 DecodeBit(ref UInt16 prob)
        {
            UInt32 bound = (_range >> 11) * prob;
            if (_code < bound)
            {
                _range = bound;
                prob = (UInt16)(prob + ((2048 - prob) >> 5));
                if (_range < 0x01000000U)
                {
                    _code = (_code << 8) | ReadByte();
                    _range <<= 8;
                }
                return 0;
            }
            else
            {
                _range -= bound;
                _code -= bound;
                prob = (UInt16)(prob - (prob >> 5));
                if (_range < 0x01000000U)
                {
                    _code = (_code << 8) | ReadByte();
                    _range <<= 8;
                }
                return 1;
            }
        }

        public UInt32 DecodeDirectBits(Int32 count)
        {
            UInt32 res = 0U;
            for (Int32 i = 0; i < count; i++)
            {
                _range >>= 1;
                UInt32 t = (_code - _range) >> 31;
                _code -= _range & (t - 1U);
                res = (res << 1) | (1U - t);
                if (_range < 0x01000000U)
                {
                    _code = (_code << 8) | ReadByte();
                    _range <<= 8;
                }
            }
            return res;
        }
    }
}
