package files

import "testing"

func TestDetect(t *testing.T) {
	cases := []struct {
		path, body string
		want       Ecosystem
	}{
		{"A.java", "", Java},
		{"Main.kt", "", Java},
		{"WEB-INF/x.jsp", "", Java},
		{"templates/mail.ftl", "", Java},
		{"main.go", "", Go},
		{"app.py", "", Python},
		{"templates/base.j2", "", Python},
		{"App.tsx", "", React},
		{"App.jsx", "", React},
		{"x.component.html", "", Angular},
		{"x.component.ts", "export class X {}", Angular},
		{"auth.guard.ts", "export class G {}", Angular},
		{"users.service.ts", "import { Injectable } from '@nestjs/common';", TSJS},
		{"users.module.ts", "import { Module } from \"@nestjs/common\";", TSJS},
		{"a.ts", "import { Component } from '@angular/core';", Angular},
		{"a.ts", "import x from 'react';", React},
		{"a.js", "const R = require('react-dom/client');", React},
		{"a.ts", "import { NextResponse } from 'next/server';", React},
		{"a.ts", "const m = await import('react');", React},
		{"a.ts", "import x from 'react-query-like';", TSJS},
		{"a.ts", "// next steps: react to events", TSJS},
		{"server.js", "const express = require('express');", TSJS},
		{"page.js", "export default () => (<div className=\"x\" />);", React},
		{"util.ts", "const a = 1;", TSJS},
		{"index.html", `<li *ngFor="let u of users">{{ u }}</li>`, Angular},
		{"index.html", `<html xmlns:th="http://www.thymeleaf.org">`, Java},
		{"base.html", `{% extends "layout.html" %}`, Python},
		{"static.html", "<p>hello</p>", Other},
		{"app.yaml", "a: 1", Other},
		{"Dockerfile", "FROM x", Other},
	}
	for _, tc := range cases {
		t.Run(tc.path+"/"+tc.body, func(t *testing.T) {
			if got := Detect(tc.path, []byte(tc.body)); got != tc.want {
				t.Errorf("Detect(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}
