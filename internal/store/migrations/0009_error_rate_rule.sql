-- Repoint the shipped "Interface errors rising" rule at a rate.
--
-- It thresholded if.in_errors > 100, and if.in_errors is the raw lifetime SNMP
-- counter. Any switch that has been up for a few weeks has passed 100, so the rule
-- fired on every physical interface at once and could never resolve: clear_duration
-- waits for the condition to stop being true, and a counter does not go down. A
-- permanently-firing rule on every port, shipped enabled, in the product whose whole
-- argument is that incumbents drown operators in noise.
--
-- if.in_errors_per_s is the same counter differenced over the poll interval, which is
-- what "errors rising" meant in the first place. One error per second on a physical
-- port is already a cable or optic worth looking at; the ten-minute hold-down keeps a
-- single burst from paging anyone.
UPDATE alert_rules
SET metric      = 'if.in_errors_per_s',
    threshold   = 1,
    description = 'Input errors arriving steadily — usually optics, cabling or duplex.'
WHERE metric = 'if.in_errors'
  AND comparison = 'gt'
  -- Only the shipped rule. Someone who has deliberately written their own rule against
  -- the raw counter keeps it; the editor now warns about that choice rather than
  -- rewriting it underneath them.
  AND name = 'Interface errors rising';
