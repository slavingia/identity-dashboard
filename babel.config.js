module.exports = (api) => {
  const isTestEnv = api.env('test');

  let targets;
  if (isTestEnv) {
    targets = 'current node';
  } else {
    targets = '> 1% or IE 11';
  }

  return {
    presets: [
      ['@babel/preset-env', { targets }],
    ],
    overrides: [
      {
        // The certificate generator runs only in a browser that has Web Crypto, which already has
        // everything these polyfills would add. Its syntax is still compiled for older browsers.
        exclude: /app\/javascript\/certificate_generator\.js$/,
        plugins: [
          ['polyfill-corejs3', { method: 'usage-global', targets }],
          ['polyfill-regenerator', { method: 'usage-global' }],
        ],
      },
    ],
  };
};
