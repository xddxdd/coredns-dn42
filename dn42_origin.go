package dn42

func (in instance) handleOrigin(r *reader, name string) (lookup, error) {
	return in.origin(r, name, false)
}
