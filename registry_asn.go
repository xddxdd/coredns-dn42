package dn42

import "fmt"

func (r *reader) autnum(num string) (object, error) {
	obj, err := r.read("aut-num", "AS"+num)
	if err != nil || obj == nil {
		return nil, err
	}
	value, err := obj.scalar("aut-num", "")
	if err != nil {
		return nil, err
	}
	got, err := asNumber(value)
	if err != nil || got != num {
		return nil, fmt.Errorf("aut-num does not match filename")
	}
	return obj, nil
}
