package dn42

func (in instance) handleOrigin6(r *reader, name string) (lookup, error) {
	return in.origin(r, name, true)
}
