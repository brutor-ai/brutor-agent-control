/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Each image of the console says what it is, and is published under the
 * name the product gives it.
 *
 * The names, titles, licences and source repositories are one list,
 * `scripts/image-names.txt`. Each Dockerfile carries the labels of its
 * edition from that list; the image workflow writes the names out (a name
 * derived from the repository the workflow runs in would change with the
 * repository), builds each image from its own Dockerfile, and gives every
 * image it publishes the two labels only the build knows: the version and
 * the revision.
 *
 * The Community package checks its own Dockerfile. The Enterprise package
 * runs this file again (it reads the edition under test) and checks
 * `enterprise/Dockerfile` as well, so the Community run reads nothing under
 * `enterprise/`.
 */

import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

import { REPO_ROOT, enterpriseUnderTest } from '../test/sourceRoots';
import { BAKE, bakeBuilds, bakeRegistryIsGhcrOnce, findWorkflows, publishedFromComponent } from '../test/workflows';

const LIST = 'scripts/image-names.txt';
/** The workflows, in this repository or at the root of the public one (`../test/workflows.ts`). */
const WORKFLOWS = findWorkflows();
const VENDOR = 'Brutor AI Ltd';
const ORGANISATION = 'https://github.com/brutor-ai/';
const VERSION_LABELS = ['org.opencontainers.image.version', 'org.opencontainers.image.revision'];

const read = (file: string): string => readFileSync(path.join(REPO_ROOT, file), 'utf8');

/**
 * The workflows the Community export adds at the public repository's root, as the monorepo keeps them. The guard
 * scans them in the export (they are among `WORKFLOWS.all` there); in the monorepo the plants read them from here.
 */
const COMMUNITY_ROOT = path.join(REPO_ROOT, '..', 'release', 'community-root', '.github', 'workflows');

/** Every workflow a run of the guard scans, and in the monorepo also those the export adds: the plants' workflows. */
function plantedWorkflows(): string[] {
    const exported = existsSync(COMMUNITY_ROOT)
        ? readdirSync(COMMUNITY_ROOT)
              .filter((name) => /\.ya?ml$/.test(name))
              .sort()
              .map((name) => path.join(COMMUNITY_ROOT, name))
        : [];
    return [...WORKFLOWS.all, ...exported];
}

/** The workflows that address the repository they run in (never to name an image): they pass. */
const ADDRESSING = ['contribution-welcome.yml', 'merged-upstream.yml'];

interface Image {
    edition: string;
    name: string;
    title: string;
    licenses: string;
    source: string;
    dockerfile: string;
}

function images(text: string = read(LIST)): Image[] {
    return text
        .split('\n')
        .filter((line) => line.trim() !== '' && !line.startsWith('#'))
        .map((line) => {
            const c = line.split('\t');
            if (c.length !== 6) throw new Error(`${LIST}: six tab-separated columns: ${JSON.stringify(line)}`);
            return { edition: c[0], name: c[1], title: c[2], licenses: c[3], source: c[4], dockerfile: c[5] };
        });
}

/** The variable of the image workflow that holds an edition's image name. */
const variableOf = (edition: string): string => (edition === 'community' ? 'COMMUNITY_IMAGE_NAME' : 'IMAGE_NAME');

/** The LABELs of a Dockerfile's last stage: the image that is shipped. One quoted value per line. */
function labels(dockerfile: string): Map<string, string> {
    const lastFrom = dockerfile.lastIndexOf('\nFROM ');
    const stage = lastFrom < 0 ? dockerfile : dockerfile.slice(lastFrom);
    const out = new Map<string, string>();
    for (const line of stage.split('\n')) {
        const m = /^\s*LABEL\s+(\S+?)=(.*)$/.exec(line);
        if (!m) continue;
        const value = m[2].trim();
        if (!/^".*"$/.test(value)) throw new Error(`one quoted value per LABEL line: ${line}`);
        if (out.has(m[1])) throw new Error(`the label ${m[1]} is set twice`);
        out.set(m[1], value.slice(1, -1));
    }
    return out;
}

function labelFaults(image: Image, have: Map<string, string>): string[] {
    const faults: string[] = [];
    const want: Array<[string, string]> = [
        ['org.opencontainers.image.title', image.title],
        ['org.opencontainers.image.licenses', image.licenses],
        ['org.opencontainers.image.source', image.source],
        ['org.opencontainers.image.vendor', VENDOR],
        ['ai.brutor.edition', image.edition],
    ];
    for (const [key, value] of want) {
        const got = have.get(key);
        if (got === undefined) faults.push(`${key} is not set (it is ${JSON.stringify(value)})`);
        else if (got !== value) faults.push(`${key} is ${JSON.stringify(got)}, not ${JSON.stringify(value)}`);
    }
    if (!have.get('org.opencontainers.image.description')?.includes('Brutor Agent Control Admin Console')) {
        faults.push('org.opencontainers.image.description names the product and the component');
    }
    for (const [key, value] of have) {
        if (['maintainer', 'version', 'description', 'org.opencontainers.image.authors', ...VERSION_LABELS].includes(key)) {
            faults.push(`the label ${key} (${JSON.stringify(value)}) is not set in a Dockerfile`);
        }
        if (value.includes('github.com/') && !value.startsWith(ORGANISATION)) {
            faults.push(`${key} names a GitHub namespace that is not the organisation's: ${JSON.stringify(value)}`);
        }
    }
    return faults;
}

/** Text that takes something from the repository the workflow runs in, in any spelling. */
const fromRepository = (text: string): boolean => /github\.repository|GITHUB_REPOSITORY/.test(text.replace(/\s+/g, ''));

/** A key or variable that holds an image name or its tags: `image:`, `images:`, `IMAGE_NAME:`, `tags:`, `IMAGE=`, `--tag=`. */
const IMAGE_KEY = /(?:^|[\s{,"'-])(?:[\w-]*image[\w-]*|tags?)\s*[:=]/i;

/** A key whose value is a block (`tags: |`): the more indented lines after it are its value. */
const BLOCK_KEY = /^(\s*)(?:-\s+)?([\w-]+):\s*[|>][+-]?\d*\s*(?:#.*)?$/;

/** A docker (or podman, buildah) command that builds, tags or pushes an image. */
const IMAGE_COMMAND = /\b(?:docker|podman|buildah)\s+(?:buildx\s+|image\s+)?(?:build|bud|push|tag|bake|manifest|imagetools)\b/;

/** A registry host at the start of a reference: `ghcr.io/`, `docker.io/`, `1234.dkr.ecr.eu-west-1.amazonaws.com/`, `localhost:5000/`. */
const REGISTRY_HOST = /^(?:docker:\/\/)?(?:(?:[a-z0-9-]+\.)+[a-z]{2,}|localhost)(?::\d+)?\//i;

/**
 * A reference into a registry that takes its path from the repository: a host, or a variable or expression
 * naming the registry, then `/` and the repository. Expressions are read whole (`${{ format('{0}', ...) }}`).
 */
function registryReference(line: string): boolean {
    const REPOSITORY = '\u0001R';
    const REGISTRY = '\u0001G';
    const text = line
        .replace(/\$\{\{([\s\S]*?)\}\}/g, (_, expression: string) =>
            fromRepository(expression) ? REPOSITORY : /registry/i.test(expression) ? REGISTRY : '\u0001X',
        )
        .replace(/\$\{[^}]*GITHUB_REPOSITORY[^}]*\}|\$GITHUB_REPOSITORY\b/g, REPOSITORY)
        .replace(/\$\{?\w*REGISTRY\w*\}?/gi, REGISTRY);
    return text
        .split(/[\s"'`=,;()|<>]+/)
        .filter((token) => token.includes(REPOSITORY))
        .some((token) => REGISTRY_HOST.test(token) || token.startsWith(`${REGISTRY}/`));
}

/**
 * Lines of a workflow, outside comments, that name an image after the repository the workflow runs in: the
 * value of an image key (`image:`, `images:`, an image variable) or of `tags:`, inline or the lines of its
 * block; a registry reference; a docker build, tag or push command, its continued lines too. The repository
 * addressed or compared (`--repo "$REPO"`, `head.repo.full_name == github.repository`) names no image.
 */
function derivedNames(workflow: string): string[] {
    const lines = workflow.split('\n');
    const naming = new Set<number>();
    let block: number | null = null;
    for (let at = 0; at < lines.length; at += 1) {
        const line = lines[at];
        const indent = line.length - line.trimStart().length;
        if (block !== null && line.trim() !== '' && indent <= block) block = null;
        if (block !== null) naming.add(at);
        const key = BLOCK_KEY.exec(line);
        if (key && IMAGE_KEY.test(`${key[2]}:`)) block = key[1].length;
        if (IMAGE_KEY.test(line) || registryReference(line)) naming.add(at);
    }
    // A command and the lines that continue it (a trailing backslash).
    for (let start = 0; start < lines.length; ) {
        let end = start;
        while (end + 1 < lines.length && /\\\s*$/.test(lines[end])) end += 1;
        if (IMAGE_COMMAND.test(lines.slice(start, end + 1).join(' '))) for (let at = start; at <= end; at += 1) naming.add(at);
        start = end + 1;
    }
    return lines
        .map((line, index) => ({ line, number: index + 1 }))
        .filter(({ line, number }) => naming.has(number - 1) && !line.trimStart().startsWith('#') && fromRepository(line))
        .map(({ line, number }) => `${number}: ${line.trim()}`);
}

/** The jobs of a workflow, by name: the text of each, comments left out. */
function jobs(workflow: string): Map<string, string> {
    const body = workflow.slice(workflow.indexOf('\njobs:\n'));
    const out = new Map<string, string>();
    const parts = body.split(/\n {2}([\w-]+):\n/);
    for (let at = 1; at + 1 < parts.length; at += 2) {
        out.set(parts[at], parts[at + 1].split('\n').filter((line) => !line.trimStart().startsWith('#')).join('\n'));
    }
    return out;
}

/** How a workflow names an image: a fault, or null when it names it as the list does. */
type Naming = (workflow: string, image: Image) => string | null;

const repositoryOf = (image: Image): string => image.name.replace(/^ghcr\.io\//, '');

/** The workflow sets the edition's variable to the name, once. */
const byVariable: Naming = (workflow, image) => {
    const variable = variableOf(image.edition);
    const repository = repositoryOf(image);
    return workflow.split(`\n  ${variable}: ${repository}\n`).length === 2 ? null : `${variable} is ${repository}, set once (${LIST})`;
};

/**
 * What the workflows of the found layout get wrong against the list. In the
 * console's own repository one workflow names, builds and publishes both
 * images. In the public repository the bake file (`BAKE`) is the one place
 * the Community image is named, tagged and given the version and revision
 * labels; the component's workflow builds the image through its bake
 * target and names no published image; and nothing names the Enterprise
 * image.
 */
function layoutFaults(image: string, publish: string, list: readonly Image[]): string[] {
    if (WORKFLOWS.layout === 'own') return workflowFaults(image, list);
    const community = list.filter((entry) => entry.edition === 'community');
    const enterprise = list.filter((entry) => entry.edition !== 'community').map(repositoryOf);
    const imageFile = path.basename(WORKFLOWS.image);
    const faults: string[] = [];
    if (bakeBuilds(image, WORKFLOWS.component) !== 1) faults.push(`${imageFile}: builds its image through ${BAKE} (${WORKFLOWS.component}), once`);
    if (image.includes('brutor-ai/brutor-agent-control-')) faults.push(`${imageFile}: names a published image; the names are in ${BAKE}`);
    if (image.includes('steps.meta.outputs.labels')) faults.push(`${imageFile}: passes the metadata action's labels, which replace the Dockerfile's`);
    if (!bakeRegistryIsGhcrOnce(publish)) faults.push(`${BAKE}: REGISTRY is ghcr.io, set once`);
    for (const entry of community) {
        const repository = repositoryOf(entry);
        if (publishedFromComponent(publish, repository, WORKFLOWS.component) !== 1) {
            faults.push(`${BAKE}: the bake target publishes ${repository} from ${WORKFLOWS.component}/, once (${LIST})`);
        }
    }
    const base = /^target "community" \{\n([\s\S]*?)^\}/m.exec(publish)?.[1] ?? '';
    for (const label of VERSION_LABELS) {
        if (!base.includes(`"${label}" = `)) faults.push(`${BAKE}: publishes an image without ${label}`);
    }
    for (const [file, text] of [...WORKFLOWS.all.map((f) => [f, readFileSync(f, 'utf8')]), [WORKFLOWS.publish, publish]]) {
        for (const name of enterprise.filter((n) => text.includes(n))) faults.push(`${path.basename(file)} names the Enterprise image ${name}`);
    }
    return faults;
}

/**
 * What is wrong with the image workflow against the list: an image name not
 * written out as the list has it, a job that builds one edition's Dockerfile
 * under another edition's name, a published image without its version or
 * revision, the metadata action's labels (they replace the Dockerfile's).
 */
function workflowFaults(workflow: string, list: readonly Image[]): string[] {
    const faults: string[] = [];
    if (workflow.split('\n  REGISTRY: ghcr.io\n').length !== 2) faults.push('REGISTRY is ghcr.io, set once');
    for (const image of list) {
        const fault = byVariable(workflow, image);
        if (fault) faults.push(fault);
    }
    if (workflow.includes('steps.meta.outputs.labels')) faults.push("passes the metadata action's labels, which replace the Dockerfile's");
    const byDockerfile = new Map(list.map((image) => [image.dockerfile, image]));
    let built = 0;
    for (const [name, text] of jobs(workflow)) {
        const dockerfiles = [...text.matchAll(/(?:\bfile:|\s-f)\s+\.\/(\S+)/g)].map((m) => m[1]);
        if (dockerfiles.length === 0) continue;
        built += 1;
        const variables = new Set([...text.matchAll(/\b(COMMUNITY_IMAGE_NAME|IMAGE_NAME)\b/g)].map((m) => m[1]));
        for (const dockerfile of dockerfiles) {
            const image = byDockerfile.get(dockerfile);
            if (!image) {
                faults.push(`job ${name} builds ${dockerfile}, which ${LIST} does not list`);
                continue;
            }
            const others = [...variables].filter((variable) => variable !== variableOf(image.edition));
            if (others.length > 0) faults.push(`job ${name} builds ${dockerfile} (the ${image.edition} image) and names it ${others.join(', ')}`);
        }
        const publishes = /\bpush:\s*\$\{\{|\bpush:\s*true|buildx build[^\n]*--push|build --push/.test(text);
        if (publishes) {
            for (const label of VERSION_LABELS) {
                if (!text.includes(`${label}=`)) faults.push(`job ${name} publishes an image without ${label}`);
            }
        }
    }
    if (built === 0) faults.push('no job builds an image');
    return faults;
}

describe('the images of the console', () => {
    const list = images();

    it('are the two editions of the Admin Console, under the names the product gives them', () => {
        expect(list.map((image) => image.edition)).toEqual(['community', 'enterprise']);
        for (const image of list) {
            const community = image.edition === 'community';
            expect(image).toEqual({
                edition: image.edition,
                name: `ghcr.io/brutor-ai/brutor-agent-control-${community ? '' : 'enterprise-'}admin-console`,
                title: `Brutor Agent Control Admin Console (${community ? 'Community' : 'Enterprise'} Edition)`,
                licenses: community ? 'Apache-2.0' : 'LicenseRef-Brutor-Proprietary',
                source: `${ORGANISATION}brutor-agent-control${community ? '' : '-enterprise'}`,
                dockerfile: community ? 'Dockerfile' : 'enterprise/Dockerfile',
            });
        }
    });

    it('each Dockerfile of the edition under test carries the labels of its edition', () => {
        const checked = list.filter((image) => image.edition === 'community' || enterpriseUnderTest());
        for (const image of checked) {
            expect({ dockerfile: image.dockerfile, faults: labelFaults(image, labels(read(image.dockerfile))) }).toEqual({
                dockerfile: image.dockerfile,
                faults: [],
            });
        }
        expect(checked.length).toBe(enterpriseUnderTest() ? 2 : 1);
    });

    it('no workflow derives a name from the repository it runs in', () => {
        expect(WORKFLOWS.all.length).toBeGreaterThanOrEqual(2);
        for (const file of WORKFLOWS.all) {
            expect({ file, derived: derivedNames(readFileSync(file, 'utf8')) }).toEqual({ file, derived: [] });
        }
    });

    it('the image workflow names, builds and labels each image as the list says', () => {
        expect(layoutFaults(readFileSync(WORKFLOWS.image, 'utf8'), readFileSync(WORKFLOWS.publish, 'utf8'), list)).toEqual([]);
    });
});

describe('the image checks', () => {
    const community: Image = {
        edition: 'community',
        name: 'ghcr.io/brutor-ai/brutor-agent-control-admin-console',
        title: 'Brutor Agent Control Admin Console (Community Edition)',
        licenses: 'Apache-2.0',
        source: 'https://github.com/brutor-ai/brutor-agent-control',
        dockerfile: 'Dockerfile',
    };
    const good = [
        'FROM node AS builder',
        'LABEL stage="builder"',
        'FROM nginx',
        'LABEL org.opencontainers.image.title="Brutor Agent Control Admin Console (Community Edition)"',
        'LABEL org.opencontainers.image.description="Brutor Agent Control Admin Console, Community Edition"',
        'LABEL org.opencontainers.image.licenses="Apache-2.0"',
        'LABEL org.opencontainers.image.source="https://github.com/brutor-ai/brutor-agent-control"',
        'LABEL org.opencontainers.image.vendor="Brutor AI Ltd"',
        'LABEL ai.brutor.edition="community"',
        '',
    ].join('\n');

    it('accept the labels of the list, and read only the shipped stage', () => {
        expect(labelFaults(community, labels(good))).toEqual([]);
        expect(labels(good).has('stage')).toBe(false);
    });

    it.each([
        [good.replace('"Apache-2.0"', '"LicenseRef-Brutor-Proprietary"'), 'licenses'],
        [good.replace('LABEL org.opencontainers.image.licenses="Apache-2.0"\n', ''), 'licenses'],
        [good.replace('brutor-ai/brutor-agent-control"', 'someone/admin-console"'), 'source'],
        [good.replace('(Community Edition)', '(Enterprise Edition)'), 'title'],
        [good.replace('Brutor AI Ltd', 'Brutor'), 'vendor'],
        [good.replace('="community"', '="enterprise"'), 'ai.brutor.edition'],
        [`${good}LABEL maintainer="A Person"\n`, 'maintainer'],
        [`${good}LABEL org.opencontainers.image.version="0.11.0"\n`, 'org.opencontainers.image.version'],
        [`${good}LABEL org.opencontainers.image.revision="abc123"\n`, 'org.opencontainers.image.revision'],
        [good.replace(/LABEL org\.opencontainers\.image\.description=.*\n/, 'LABEL description="A React app"\n'), 'description'],
    ])('catch a Dockerfile whose %#th label is wrong (%s)', (dockerfile, about) => {
        expect(labelFaults(community, labels(dockerfile)).some((fault) => fault.includes(about))).toBe(true);
    });

    it('catch a name taken from the repository, in any spelling', () => {
        for (const line of [
            '  IMAGE_NAME: ${{ github.repository }}',
            '          images: ghcr.io/${{github.repository}}',
            '          docker build -t "ghcr.io/$GITHUB_REPOSITORY:test" .',
        ]) {
            expect({ line, derived: derivedNames(line).length }).toEqual({ line, derived: 1 });
        }
        for (const line of ['  IMAGE_NAME: brutor-ai/brutor-agent-control-admin-console', '  # never ${{ github.repository }}']) {
            expect({ line, derived: derivedNames(line) }).toEqual({ line, derived: [] });
        }
    });

    /**
     * A name taken from the repository, in each place a workflow names an image: an `image:`, `images:` or image
     * variable's value, a `tags:` value (inline or a block), a registry reference, a docker build, tag or push
     * command (its continued lines too). [the planted text, the line it must report].
     */
    const namings: Array<[string, string]> = [
        ['  IMAGE_NAME: ${{ github.repository }}\n', 'IMAGE_NAME: ${{ github.repository }}'],
        ['  COMMUNITY_IMAGE_NAME: ${{github.repository}}-admin-console\n', 'COMMUNITY_IMAGE_NAME: ${{github.repository}}-admin-console'],
        ['    container:\n      image: ${{ github.repository }}:ci\n', 'image: ${{ github.repository }}:ci'],
        ['    services:\n      console:\n        image: "${{ github.repository }}"\n', 'image: "${{ github.repository }}"'],
        ['      - uses: docker/metadata-action@v5\n        with:\n          images: ${{ github.repository }}\n', 'images: ${{ github.repository }}'],
        ['        with:\n          images: |\n            ${{ github.repository }}\n', '${{ github.repository }}'],
        ['        with:\n          tags: ${{ github.repository }}:latest\n', 'tags: ${{ github.repository }}:latest'],
        ['        with:\n          tags: |\n            x/y:1\n            ${{ github.repository }}:${{ github.sha }}\n', '${{ github.repository }}:${{ github.sha }}'],
        ['        with:\n          tags: >-\n            ${{ format(\'{0}:ci\', github.repository) }}\n', "${{ format('{0}:ci', github.repository) }}"],
        ['        run: echo "IMAGE=${GITHUB_REPOSITORY,,}" >> "$GITHUB_ENV"\n', 'run: echo "IMAGE=${GITHUB_REPOSITORY,,}" >> "$GITHUB_ENV"'],
        ['        run: echo "ref=ghcr.io/${GITHUB_REPOSITORY}" >> "$GITHUB_OUTPUT"\n', 'run: echo "ref=ghcr.io/${GITHUB_REPOSITORY}" >> "$GITHUB_OUTPUT"'],
        ['        run: cosign sign --yes docker.io/${{ github.repository }}@"$DIGEST"\n', 'run: cosign sign --yes docker.io/${{ github.repository }}@"$DIGEST"'],
        ['        run: skopeo inspect docker://quay.io/$GITHUB_REPOSITORY\n', 'run: skopeo inspect docker://quay.io/$GITHUB_REPOSITORY'],
        ['        run: crane digest ${{ env.REGISTRY }}/${{ github.repository }}:1\n', 'run: crane digest ${{ env.REGISTRY }}/${{ github.repository }}:1'],
        ['        run: crane digest "$REGISTRY/$GITHUB_REPOSITORY"\n', 'run: crane digest "$REGISTRY/$GITHUB_REPOSITORY"'],
        ['        run: crane digest 1234.dkr.ecr.eu-west-1.amazonaws.com/${{ github.repository }}\n', 'run: crane digest 1234.dkr.ecr.eu-west-1.amazonaws.com/${{ github.repository }}'],
        ['          images: ghcr.io/${{github.repository}}\n', 'images: ghcr.io/${{github.repository}}'],
        ['        run: docker build -t "ghcr.io/$GITHUB_REPOSITORY:test" .\n', 'run: docker build -t "ghcr.io/$GITHUB_REPOSITORY:test" .'],
        ['        run: docker build -t "$GITHUB_REPOSITORY:test" .\n', 'run: docker build -t "$GITHUB_REPOSITORY:test" .'],
        ['        run: docker push ${{ github.repository }}:latest\n', 'run: docker push ${{ github.repository }}:latest'],
        ['        run: docker tag local "${GITHUB_REPOSITORY}:1"\n', 'run: docker tag local "${GITHUB_REPOSITORY}:1"'],
        ['        run: |\n          docker buildx build \\\n            --push \\\n            -t "${{ github.repository }}:ci" \\\n            .\n', '-t "${{ github.repository }}:ci" \\'],
        ['        run: docker buildx bake --set "*.tags=$GITHUB_REPOSITORY" admin-console\n', 'run: docker buildx bake --set "*.tags=$GITHUB_REPOSITORY" admin-console'],
    ];

    it('catch a name taken from the repository in each place a workflow names an image', () => {
        for (const [text, reported] of namings) {
            expect({ text, derived: derivedNames(text).map((line) => line.replace(/^\d+: /, '')) }).toEqual({ text, derived: [reported] });
        }
    });

    it('catch it planted in every workflow the guard scans, the exported ones too', () => {
        const files = plantedWorkflows();
        expect(files.map((file) => path.basename(file))).toEqual(expect.arrayContaining(ADDRESSING));
        for (const file of files) {
            const text = readFileSync(file, 'utf8');
            const before = derivedNames(text);
            for (const [plant, reported] of namings) {
                const planted = `${text.endsWith('\n') ? text : `${text}\n`}${plant}`;
                const at = planted.split('\n').map((line) => line.trim()).lastIndexOf(reported) + 1;
                expect({ file, plant, derived: derivedNames(planted) }).toEqual({ file, plant, derived: [...before, `${at}: ${reported}`] });
            }
        }
    });

    it('catch it in the workflows of either layout the guard finds', () => {
        const base = mkdtempSync(path.join(os.tmpdir(), 'image-names-'));
        try {
            const put = (file: string, text: string): void => {
                mkdirSync(path.dirname(file), { recursive: true });
                writeFileSync(file, text);
            };
            const plant = 'jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: docker push ${{ github.repository }}:latest\n';
            // The public repository (the Community export): the root's workflows, the console a component directory.
            const exported = path.join(base, 'public');
            put(path.join(exported, '.github/workflows/admin-console.yml'), 'name: x\n');
            put(path.join(exported, '.github/workflows/contribution-welcome.yml'), plant);
            put(path.join(exported, 'package/docker-bake.hcl'), '');
            mkdirSync(path.join(exported, 'admin-console'));
            // The console's own repository.
            const own = path.join(base, 'own');
            put(path.join(own, '.github/workflows/docker-build.yml'), 'name: x\n');
            put(path.join(own, '.github/workflows/ci.yml'), plant);
            for (const root of [path.join(exported, 'admin-console'), own]) {
                const found = findWorkflows(root);
                const derived = found.all.flatMap((file) => derivedNames(readFileSync(file, 'utf8')).map((line) => `${path.basename(file)}:${line}`));
                expect({ root, derived }).toEqual({ root, derived: [`${found.layout === 'own' ? 'ci.yml' : 'contribution-welcome.yml'}:5: - run: docker push \${{ github.repository }}:latest`] });
            }
        } finally {
            rmSync(base, { recursive: true, force: true });
        }
    });

    it('pass the repository addressed, never named: the exported workflows that compare and address it', () => {
        for (const line of [
            '    if: github.event.pull_request.head.repo.full_name != github.repository',
            '      github.event.pull_request.head.repo.full_name == github.repository &&',
            '          REPO: ${{ github.repository }}',
            '          gh pr edit "$PR" --repo "$GITHUB_REPOSITORY" --add-label contribution',
            '          gh api "repos/${{ github.repository }}/issues/$PR/comments"',
            '          echo "https://github.com/${{ github.repository }}/pull/$PR"',
        ]) {
            expect({ line, derived: derivedNames(line) }).toEqual({ line, derived: [] });
        }
        const files = plantedWorkflows().filter((file) => ADDRESSING.includes(path.basename(file)));
        expect(files.map((file) => path.basename(file)).sort()).toEqual(ADDRESSING);
        for (const file of files) {
            const text = readFileSync(file, 'utf8');
            expect(/github\.repository/.test(text), `${file} addresses the repository`).toBe(true);
            expect({ file, derived: derivedNames(text) }).toEqual({ file, derived: [] });
        }
    });

    it('catch a workflow that names, builds or labels an image other than as the list says', () => {
        const list = images();
        const image = readFileSync(WORKFLOWS.image, 'utf8');
        const publish = readFileSync(WORKFLOWS.publish, 'utf8');
        expect(layoutFaults(image, publish, list)).toEqual([]);
        const metadata = (text: string): string => text.replace(/labels: \|\n(\s+org\..*\n)+/, 'labels: ${{ steps.meta.outputs.labels }}\n');
        // [image workflow, publish workflow, the fault expected]. In the console's own repository they are one file.
        const planted: Array<[string, string, string]> =
            WORKFLOWS.layout === 'own'
                ? [
                      [image.replace('\n  IMAGE_NAME: brutor-ai/', '\n  IMAGE_NAME: someone/'), publish, 'IMAGE_NAME is'],
                      [image.replace('\n  COMMUNITY_IMAGE_NAME: brutor-ai/brutor-agent-control-admin-console\n', '\n'), publish, 'COMMUNITY_IMAGE_NAME is'],
                      [image.replace('file: ./enterprise/Dockerfile', 'file: ./Dockerfile'), publish, 'the community image) and names it IMAGE_NAME'],
                      [image.replace(/\n {12}org\.opencontainers\.image\.revision=.*/, ''), publish, 'without org.opencontainers.image.revision'],
                      [image.replace(/--label "org\.opencontainers\.image\.version=[^"]*" \\\n\s*/, ''), publish, 'without org.opencontainers.image.version'],
                      [metadata(image), publish, "the metadata action's labels"],
                  ]
                : [
                      [image.replace(`${BAKE} admin-console --load`, `${BAKE} core-gateway --load`), publish, 'builds its image through'],
                      [`${image}  COMMUNITY_IMAGE_NAME: brutor-ai/brutor-agent-control-admin-console\n`, publish, 'names a published image'],
                      [image, publish.replace('tags("brutor-ai/brutor-agent-control-admin-console")', 'tags("someone/admin-console")'), 'the bake target publishes'],
                      [image, publish.replace('dockerfile = "admin-console/Dockerfile"', 'dockerfile = "elsewhere/Dockerfile"'), 'the bake target publishes'],
                      [image, publish.replace('default = "ghcr.io"', 'default = "docker.io"'), 'REGISTRY is ghcr.io'],
                      [image, publish.replace(/\n\s*"org\.opencontainers\.image\.revision" = .*/, ''), 'without org.opencontainers.image.revision'],
                      [image, publish.replace(/\n\s*"org\.opencontainers\.image\.version" = .*/, ''), 'without org.opencontainers.image.version'],
                      [image, `${publish}# ghcr.io/brutor-ai/brutor-agent-control-enterprise-admin-console\n`, 'names the Enterprise image'],
                      [`${image}          labels: \${{ steps.meta.outputs.labels }}\n`, publish, "the metadata action's labels"],
                  ];
        for (const [imageText, publishText, about] of planted) {
            expect(imageText === image && publishText === publish ? `${about}: the plant changed nothing` : '').toBe('');
            const faults = layoutFaults(imageText, publishText, list);
            expect(faults.some((fault) => fault.includes(about)), `${about}: ${faults.join('; ')}`).toBe(true);
        }
    });

    it('read the list as six tab-separated columns', () => {
        expect(() => images('community ghcr.io/x title Apache-2.0 https://x Dockerfile\n')).toThrow(/six tab-separated columns/);
    });
});
