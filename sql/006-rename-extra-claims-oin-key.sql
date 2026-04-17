UPDATE refresh_tokens
SET extra_claims = (extra_claims - 'oin_number') || jsonb_build_object('oin', extra_claims->>'oin_number')
WHERE extra_claims ? 'oin_number';
