import { describe, expect, test } from 'vitest';
import { parseDateInput } from '../public/lib/dates.js';

describe('parseDateInput', () => {
  test.each([
    ['now', 1000, 1000],
    ['+1h', 1000, 4600],
    ['-30m', 1000, -800],
    ['+2d', 1000, 173800],
    ['+10s', 1000, 1010],
    ['1700000000', 1000, 1700000000],
    ['2030-01-01T00:00:00Z', 1000, 1893456000],
    ['  now  ', 5, 5],
  ])('parses %s', (text, now, expected) => {
    expect(parseDateInput(text, now)).toBe(expected);
  });

  test.each(['1.5', 'abc', '', '+1x', '+h', '2030-13-45'])('returns null for %j', (text) => {
    expect(parseDateInput(text, 1000)).toBeNull();
  });
});
