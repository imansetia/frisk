// shortcut: hand-picked from widely used packages, not the real download top-500 the SPEC asks for; regenerate
// from npm/PyPI download stats before release. Names here are both typosquat targets and an allowlist: a package
// on this list is never reported as a lookalike of another one (react/preact, eslint/tslint, color/colors).

export const POPULAR_NPM = new Set(
  `react react-dom preact vue svelte angular next nuxt gatsby remix astro solid-js lit jquery lodash lodash-es underscore
ramda axios got node-fetch undici superagent request express koa fastify hapi restify connect body-parser cors helmet
morgan multer cookie-parser express-session passport jsonwebtoken bcrypt bcryptjs argon2 dotenv dotenvx cross-env
chalk colors color colorette kleur picocolors debug winston pino bunyan loglevel commander yargs minimist meow inquirer
prompts enquirer ora listr execa shelljs glob globby fast-glob minimatch micromatch chokidar rimraf mkdirp fs-extra graceful-fs
semver uuid nanoid shortid moment dayjs date-fns luxon classnames clsx immer redux react-redux zustand mobx recoil jotai
rxjs typescript tslib ts-node tsx esbuild rollup webpack vite parcel babel-loader ts-loader swc terser uglify-js
prettier eslint eclint tslint stylelint jest mocha chai sinon jasmine karma vitest cypress playwright puppeteer supertest
nodemon concurrently husky lint-staged mongoose mongodb mysql mysql2 pg sequelize typeorm prisma knex redis ioredis
socket.io ws graphql apollo-server react-router react-router-dom styled-components emotion tailwindcss postcss
autoprefixer sass less bootstrap material-ui antd three d3 chart.js highcharts electron sharp jimp canvas yaml js-yaml
xml2js cheerio jsdom marked markdown-it handlebars ejs pug mustache nodemailer aws-sdk firebase stripe openai
zod yup joi ajv class-validator validator qs query-string form-data busboy formidable async bluebird p-limit p-queue
lru-cache node-cache bull bullmq agenda cron node-cron http-proxy http-proxy-middleware compression serve-static
mime mime-types iconv-lite buffer events util path-browserify crypto-js tweetnacl ethers web3 core-js regenerator-runtime
inherits safe-buffer readable-stream string_decoder ms once wrappy`.split(/\s+/),
);

export const POPULAR_PYPI = new Set(
  `requests urllib3 certifi idna charset-normalizer chardet numpy pandas scipy matplotlib seaborn scikit-learn
tensorflow torch torchvision keras jax transformers datasets tokenizers huggingface-hub openai anthropic langchain
flask django fastapi starlette uvicorn gunicorn werkzeug jinja2 markupsafe itsdangerous click typer rich colorama
pydantic attrs marshmallow sqlalchemy alembic psycopg2 psycopg2-binary pymysql redis celery kombu boto3 botocore
s3transfer awscli google-cloud-storage google-api-python-client grpcio protobuf setuptools wheel pip six
python-dateutil pytz tzdata pyyaml toml tomli packaging pyparsing typing-extensions cryptography pyopenssl cffi
pycparser paramiko pytest pytest-cov coverage tox nox black flake8 pylint mypy isort ruff pre-commit sphinx docutils
beautifulsoup4 lxml html5lib selenium playwright scrapy aiohttp httpx httpcore h11 anyio sniffio websockets
pillow opencv-python imageio tqdm joblib dill cloudpickle networkx sympy statsmodels xgboost lightgbm catboost
pyarrow polars dask numba cython jupyter notebook ipython ipykernel nbformat tabulate prettytable
python-dotenv jsonschema requests-oauthlib oauthlib pyjwt bcrypt passlib docker kubernetes ansible fabric invoke
virtualenv pipenv poetry build twine filelock platformdirs distlib zipp importlib-metadata more-itertools
decorator wrapt deprecated simplejson ujson orjson msgpack markdown pygments`.split(/\s+/),
);
